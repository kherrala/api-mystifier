//! Stateful Session Engine with Complicated 4-Phase Handshake, Rolling Step Tokens,
//! and Unpredictable Random Expiration.
//!
//! Handshake sequence (`X-Session-Phase` header):
//! 1. `HELLO_INIT`      (req: `X-Client-Nonce`)
//!                      -> resp: `X-Session-Pending-Id`, `X-Server-Salt`, `X-Handshake-Puzzle: <seed>:<mod>`
//! 2. `CHALLENGE_SOLVE` (req: `X-Session-Pending-Id`, `X-Puzzle-Proof`)
//!                      -> resp: `X-Ephemeral-Key-Fragment`, `X-Required-Cipher-Suite: COBOL-CFB-99`
//! 3. `BIND_CONTEXT`    (req: `X-Session-Pending-Id`, `X-Context-Signature`, `X-Session-Pledge`)
//!                      -> resp: `X-Activation-Code`
//! 4. `ACTIVATE_LEASE`  (req: `X-Session-Pending-Id`, `X-Activation-Code`)
//!                      -> resp: `X-Session-Token`, `X-Next-Session-Step-Token`
//!
//! Once active, every API call MUST supply `X-Session-Token` AND the rolling `X-Session-Step-Token`
//! returned by the previous call. Sessions expire at a hidden random TTL between `min_ttl` and `max_ttl`
//! AND have a configurable random chance (`random_expire_pct`) of spontaneously combusting mid-session!

use crate::crypto::{hex_encode, hex_encode_upper, hmac_sha1, hmac_sha256, sha1, FastPrng};
use crate::platform::Instant;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

pub const REQUIRED_SESSION_PLEDGE: &str = "I-ACCEPT-ARBITRARY-EXPIRATION";
pub const REQUIRED_CIPHER_SUITE: &str = "COBOL-CFB-99";

#[derive(Debug, Clone)]
pub struct SessionError {
    pub error_code: &'static str,
    pub detail: String,
}

impl SessionError {
    fn new(error_code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            error_code,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone)]
enum PendingPhase {
    AwaitingChallenge {
        client_id: String,
        client_nonce: String,
        server_salt: String,
        puzzle_seed: u64,
        puzzle_mod: u64,
        created: Instant,
    },
    AwaitingBind {
        client_id: String,
        key_fragment: String,
        created: Instant,
    },
    AwaitingActivation {
        client_id: String,
        activation_code: String,
        created: Instant,
    },
}

/// Upper bound on concurrently pending handshakes (memory guard for public deployments).
const MAX_PENDING_HANDSHAKES: usize = 4096;
/// How long a pending handshake phase stays valid.
const PENDING_PHASE_WINDOW_SECS: u64 = 30;

impl PendingPhase {
    fn created(&self) -> Instant {
        match self {
            PendingPhase::AwaitingChallenge { created, .. }
            | PendingPhase::AwaitingBind { created, .. }
            | PendingPhase::AwaitingActivation { created, .. } => *created,
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveSession {
    client_id: String,
    expected_step_token: String,
    calls_served: u64,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct HelloInitOutput {
    pub pending_id: String,
    pub server_salt: String,
    pub puzzle_spec: String,
}

#[derive(Debug, Clone)]
pub struct ChallengeSolveOutput {
    pub key_fragment: String,
    pub cipher_suite: &'static str,
}

#[derive(Debug, Clone)]
pub struct ActivateOutput {
    pub session_token: String,
    pub initial_step_token: String,
}

/// Compute the deterministic Phase-2 puzzle proof for a client.
pub fn compute_puzzle_proof(
    hmac_secret: &str,
    client_nonce: &str,
    server_salt: &str,
    puzzle_seed: u64,
    puzzle_mod: u64,
) -> String {
    let mac = hmac_sha1(
        hmac_secret.as_bytes(),
        format!("{}:{}", client_nonce, server_salt).as_bytes(),
    );
    let head = u64::from_be_bytes([
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
    ]);
    let folded = (head ^ puzzle_seed) % puzzle_mod.max(1);
    format!("{:016X}:{}", folded, &hex_encode_upper(&mac)[16..32])
}

/// Compute the deterministic Phase-3 context binding signature.
pub fn compute_context_signature(
    hmac_secret: &str,
    pending_id: &str,
    key_fragment: &str,
    client_id: &str,
) -> String {
    let sig = hmac_sha256(
        hmac_secret.as_bytes(),
        format!("{}:{}:{}", pending_id, key_fragment, client_id).as_bytes(),
    );
    hex_encode(&sig)
}

/// Thread-safe stateful session manager with random expiration.
pub struct StatefulSessionManager {
    inner: Mutex<SessionInner>,
    hmac_secret: String,
    min_ttl_secs: u64,
    max_ttl_secs: u64,
    random_expire_pct: u8,
}

struct SessionInner {
    pending: HashMap<String, PendingPhase>,
    active: HashMap<String, ActiveSession>,
    prng: FastPrng,
}

impl StatefulSessionManager {
    pub fn new(
        hmac_secret: String,
        min_ttl_secs: u64,
        max_ttl_secs: u64,
        random_expire_pct: u8,
    ) -> Self {
        Self {
            inner: Mutex::new(SessionInner {
                pending: HashMap::new(),
                active: HashMap::new(),
                prng: FastPrng::from_entropy(0x1999_C0B0_1E55),
            }),
            hmac_secret,
            min_ttl_secs: min_ttl_secs.max(1),
            max_ttl_secs: max_ttl_secs.max(min_ttl_secs.max(1)),
            random_expire_pct: random_expire_pct.min(100),
        }
    }

    /// Phase 1: `HELLO_INIT`
    pub fn phase1_hello_init(
        &self,
        client_id: &str,
        client_nonce: &str,
    ) -> Result<HelloInitOutput, SessionError> {
        if client_nonce.trim().len() < 8 {
            return Err(SessionError::new(
                "E-6002",
                "Phase 1 HELLO_INIT requires X-Client-Nonce of at least 8 characters",
            ));
        }
        let mut guard = self.inner.lock().unwrap();
        // Bound memory on a public endpoint: drop handshakes past their phase window and
        // expired sessions, and refuse new handshakes while the table is still full.
        if guard.pending.len() >= MAX_PENDING_HANDSHAKES {
            guard.pending.retain(|_, p| {
                p.created().elapsed() <= Duration::from_secs(PENDING_PHASE_WINDOW_SECS)
            });
            let now = Instant::now();
            guard.active.retain(|_, a| a.expires_at > now);
            if guard.pending.len() >= MAX_PENDING_HANDSHAKES {
                return Err(SessionError::new(
                    "E-6002",
                    "Mainframe handshake queue is full; retry HELLO_INIT after the next batch window",
                ));
            }
        }
        let r1 = guard.prng.next_u64();
        let r2 = guard.prng.next_u64();
        let puzzle_seed = guard.prng.next_u64();
        let puzzle_mod = guard.prng.range_u64(997, 999_983);

        let pending_id = format!(
            "PEND-{}",
            &hex_encode_upper(&sha1(format!("{}-{:016x}", client_id, r1).as_bytes()))[..14]
        );
        let server_salt = format!("SALT-{:016X}", r2);

        guard.pending.insert(
            pending_id.clone(),
            PendingPhase::AwaitingChallenge {
                client_id: client_id.to_string(),
                client_nonce: client_nonce.trim().to_string(),
                server_salt: server_salt.clone(),
                puzzle_seed,
                puzzle_mod,
                created: Instant::now(),
            },
        );

        Ok(HelloInitOutput {
            pending_id,
            server_salt,
            puzzle_spec: format!("{}:{}", puzzle_seed, puzzle_mod),
        })
    }

    /// Phase 2: `CHALLENGE_SOLVE`
    pub fn phase2_challenge_solve(
        &self,
        client_id: &str,
        pending_id: &str,
        puzzle_proof: &str,
    ) -> Result<ChallengeSolveOutput, SessionError> {
        let mut guard = self.inner.lock().unwrap();
        let state = guard.pending.remove(pending_id).ok_or_else(|| {
            SessionError::new(
                "E-6002",
                format!("Unknown or expired X-Session-Pending-Id '{}'", pending_id),
            )
        })?;

        match state {
            PendingPhase::AwaitingChallenge {
                client_id: expected_cli,
                client_nonce,
                server_salt,
                puzzle_seed,
                puzzle_mod,
                created,
            } => {
                if expected_cli != client_id || created.elapsed() > Duration::from_secs(30) {
                    return Err(SessionError::new(
                        "E-6002",
                        "Phase 2 client mismatch or handshake window (>30s) elapsed",
                    ));
                }
                let expected = compute_puzzle_proof(
                    &self.hmac_secret,
                    &client_nonce,
                    &server_salt,
                    puzzle_seed,
                    puzzle_mod,
                );
                if puzzle_proof.trim() != expected {
                    return Err(SessionError::new(
                        "E-6002",
                        format!(
                            "Phase 2 X-Puzzle-Proof mismatch (expected prefix '{}...'). Formula: let mac = HMAC-SHA1(secret, client_nonce+':'+server_salt); format!('{{:016X}}:{{}}', (u64_be(mac[0..8]) ^ seed) % mod, UPPER_HEX(mac)[16..32])",
                            &expected[..8]
                        ),
                    ));
                }
                let frag_num = guard.prng.next_u64();
                let key_fragment = format!("KFRAG-{:016X}", frag_num);
                guard.pending.insert(
                    pending_id.to_string(),
                    PendingPhase::AwaitingBind {
                        client_id: expected_cli,
                        key_fragment: key_fragment.clone(),
                        created: Instant::now(),
                    },
                );
                Ok(ChallengeSolveOutput {
                    key_fragment,
                    cipher_suite: REQUIRED_CIPHER_SUITE,
                })
            }
            _ => Err(SessionError::new(
                "E-6002",
                "Handshake phase out of order: expected Phase 2 CHALLENGE_SOLVE",
            )),
        }
    }

    /// Phase 3: `BIND_CONTEXT`
    pub fn phase3_bind_context(
        &self,
        client_id: &str,
        pending_id: &str,
        context_sig: &str,
        pledge: &str,
        cipher_suite: &str,
    ) -> Result<String, SessionError> {
        if pledge.trim() != REQUIRED_SESSION_PLEDGE {
            return Err(SessionError::new(
                "E-6002",
                format!(
                    "Phase 3 BIND_CONTEXT requires exact X-Session-Pledge: {}",
                    REQUIRED_SESSION_PLEDGE
                ),
            ));
        }
        if cipher_suite.trim() != REQUIRED_CIPHER_SUITE {
            return Err(SessionError::new(
                "E-6002",
                format!(
                    "Phase 3 BIND_CONTEXT requires X-Cipher-Suite: {}",
                    REQUIRED_CIPHER_SUITE
                ),
            ));
        }

        let mut guard = self.inner.lock().unwrap();
        let state = guard.pending.remove(pending_id).ok_or_else(|| {
            SessionError::new(
                "E-6002",
                format!("Unknown or expired X-Session-Pending-Id '{}'", pending_id),
            )
        })?;

        match state {
            PendingPhase::AwaitingBind {
                client_id: expected_cli,
                key_fragment,
                created,
            } => {
                if expected_cli != client_id || created.elapsed() > Duration::from_secs(30) {
                    return Err(SessionError::new(
                        "E-6002",
                        "Phase 3 client mismatch or handshake timeout (>30s)",
                    ));
                }
                let expected = compute_context_signature(
                    &self.hmac_secret,
                    pending_id,
                    &key_fragment,
                    client_id,
                );
                if !context_sig.trim().eq_ignore_ascii_case(&expected) {
                    return Err(SessionError::new(
                        "E-6002",
                        format!(
                            "Phase 3 X-Context-Signature mismatch (expected prefix '{}...'). Formula: lowercase_hex(HMAC-SHA256(secret, pending_id+':'+key_fragment+':'+client_id))",
                            &expected[..8]
                        ),
                    ));
                }
                let act_num = guard.prng.next_u64();
                let activation_code = format!("ACT-{:016X}", act_num);
                guard.pending.insert(
                    pending_id.to_string(),
                    PendingPhase::AwaitingActivation {
                        client_id: expected_cli,
                        activation_code: activation_code.clone(),
                        created: Instant::now(),
                    },
                );
                Ok(activation_code)
            }
            _ => Err(SessionError::new(
                "E-6002",
                "Handshake phase out of order: expected Phase 3 BIND_CONTEXT",
            )),
        }
    }

    /// Phase 4: `ACTIVATE_LEASE` -> mints an active stateful session with hidden random TTL
    /// and an initial rolling step token!
    pub fn phase4_activate_lease(
        &self,
        client_id: &str,
        pending_id: &str,
        activation_code: &str,
    ) -> Result<ActivateOutput, SessionError> {
        let mut guard = self.inner.lock().unwrap();
        let state = guard.pending.remove(pending_id).ok_or_else(|| {
            SessionError::new(
                "E-6002",
                format!("Unknown or expired X-Session-Pending-Id '{}'", pending_id),
            )
        })?;

        match state {
            PendingPhase::AwaitingActivation {
                client_id: expected_cli,
                activation_code: expected_code,
                created,
            } => {
                if expected_cli != client_id || created.elapsed() > Duration::from_secs(30) {
                    return Err(SessionError::new(
                        "E-6002",
                        "Phase 4 client mismatch or handshake timeout (>30s)",
                    ));
                }
                if activation_code.trim() != expected_code {
                    return Err(SessionError::new(
                        "E-6002",
                        "Phase 4 X-Activation-Code mismatch",
                    ));
                }

                let rand_ttl = guard.prng.range_u64(self.min_ttl_secs, self.max_ttl_secs);
                let tok_seed = guard.prng.next_u64();
                let step_seed = guard.prng.next_u64();

                let session_token = format!(
                    "SESS-1999-{}",
                    &hex_encode_upper(&sha1(
                        format!("{}-{:016x}", pending_id, tok_seed).as_bytes()
                    ))[..18]
                );
                let initial_step_token = format!("STEP-{:016X}", step_seed);

                guard.active.insert(
                    session_token.clone(),
                    ActiveSession {
                        client_id: expected_cli,
                        expected_step_token: initial_step_token.clone(),
                        calls_served: 0,
                        expires_at: Instant::now() + Duration::from_secs(rand_ttl),
                    },
                );

                Ok(ActivateOutput {
                    session_token,
                    initial_step_token,
                })
            }
            _ => Err(SessionError::new(
                "E-6002",
                "Handshake phase out of order: expected Phase 4 ACTIVATE_LEASE",
            )),
        }
    }

    /// Validate an active stateful session and rotate its rolling step token.
    /// May randomly expire the session according to its hidden random TTL or spontaneous expiry chance!
    /// Returns `(next_step_token, warning_codes)`.
    pub fn validate_and_advance(
        &self,
        client_id: &str,
        session_token: Option<&str>,
        step_token: Option<&str>,
    ) -> Result<(String, Vec<String>), SessionError> {
        let token = session_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SessionError::new(
                    "E-6001",
                    "Missing X-Session-Token; complete the 4-phase stateful handshake first",
                )
            })?;
        let provided_step = step_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SessionError::new(
                    "E-6004",
                    "Missing rolling X-Session-Step-Token from previous response",
                )
            })?;

        let mut guard = self.inner.lock().unwrap();
        let now = Instant::now();

        let (expired_by_ttl, bad_client, bad_step, calls) = {
            let sess = guard.active.get(token).ok_or_else(|| {
                SessionError::new(
                    "E-6001",
                    "Unrecognized or previously expired X-Session-Token",
                )
            })?;
            (
                now >= sess.expires_at,
                sess.client_id != client_id,
                sess.expected_step_token != provided_step,
                sess.calls_served,
            )
        };
        let should_spontaneously_expire = calls >= 1
            && self.random_expire_pct > 0
            && (guard.prng.range_u64(1, 100) as u8) <= self.random_expire_pct;

        if bad_client {
            return Err(SessionError::new(
                "E-6001",
                "Session token is bound to a different client identity",
            ));
        }

        if expired_by_ttl {
            guard.active.remove(token);
            return Err(SessionError::new(
                "E-6003",
                "Stateful session expired (its undisclosed randomized TTL elapsed)",
            ));
        }

        if bad_step {
            return Err(SessionError::new(
                "E-6004",
                "Rolling X-Session-Step-Token mismatch (replay or skipped state transition)",
            ));
        }

        if should_spontaneously_expire {
            guard.active.remove(token);
            return Err(SessionError::new(
                "E-6003",
                "Stateful session spontaneously evicted by random mainframe CICS garbage collection! Restart 4-phase handshake.",
            ));
        }

        let next_step = format!("STEP-{:016X}", guard.prng.next_u64());
        if let Some(sess) = guard.active.get_mut(token) {
            sess.expected_step_token = next_step.clone();
            sess.calls_served += 1;
        }

        Ok((next_step, vec!["W-409".to_string()]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_phase_handshake_and_rolling_step_tokens() {
        let secret = "SECRET-1999";
        let mgr = StatefulSessionManager::new(secret.to_string(), 30, 60, 0);

        let p1 = mgr
            .phase1_hello_init("cli-1", "client-nonce-12345")
            .unwrap();
        let (seed_s, mod_s) = p1.puzzle_spec.split_once(':').unwrap();
        let proof = compute_puzzle_proof(
            secret,
            "client-nonce-12345",
            &p1.server_salt,
            seed_s.parse().unwrap(),
            mod_s.parse().unwrap(),
        );
        let p2 = mgr
            .phase2_challenge_solve("cli-1", &p1.pending_id, &proof)
            .unwrap();
        let ctx_sig = compute_context_signature(secret, &p1.pending_id, &p2.key_fragment, "cli-1");
        let act_code = mgr
            .phase3_bind_context(
                "cli-1",
                &p1.pending_id,
                &ctx_sig,
                REQUIRED_SESSION_PLEDGE,
                p2.cipher_suite,
            )
            .unwrap();
        let active = mgr
            .phase4_activate_lease("cli-1", &p1.pending_id, &act_code)
            .unwrap();

        // Call 1 succeeds and rotates step token
        let (step2, warns) = mgr
            .validate_and_advance(
                "cli-1",
                Some(&active.session_token),
                Some(&active.initial_step_token),
            )
            .unwrap();
        assert!(warns.contains(&"W-409".to_string()));

        // Reusing old step token fails!
        let err = mgr
            .validate_and_advance(
                "cli-1",
                Some(&active.session_token),
                Some(&active.initial_step_token),
            )
            .unwrap_err();
        assert_eq!(err.error_code, "E-6004");

        // Using rotated step2 succeeds!
        let (_step3, _) = mgr
            .validate_and_advance("cli-1", Some(&active.session_token), Some(&step2))
            .unwrap();
    }

    #[test]
    fn spontaneous_random_expiration_triggers() {
        let secret = "SECRET-1999";
        // 100% spontaneous expiration chance after call #1!
        let mgr = StatefulSessionManager::new(secret.to_string(), 60, 120, 100);
        let p1 = mgr.phase1_hello_init("cli-2", "nonce-abcdefgh").unwrap();
        let (seed_s, mod_s) = p1.puzzle_spec.split_once(':').unwrap();
        let proof = compute_puzzle_proof(
            secret,
            "nonce-abcdefgh",
            &p1.server_salt,
            seed_s.parse().unwrap(),
            mod_s.parse().unwrap(),
        );
        let p2 = mgr
            .phase2_challenge_solve("cli-2", &p1.pending_id, &proof)
            .unwrap();
        let ctx_sig = compute_context_signature(secret, &p1.pending_id, &p2.key_fragment, "cli-2");
        let act_code = mgr
            .phase3_bind_context(
                "cli-2",
                &p1.pending_id,
                &ctx_sig,
                REQUIRED_SESSION_PLEDGE,
                p2.cipher_suite,
            )
            .unwrap();
        let active = mgr
            .phase4_activate_lease("cli-2", &p1.pending_id, &act_code)
            .unwrap();

        // Call #1 succeeds
        let (step2, _) = mgr
            .validate_and_advance(
                "cli-2",
                Some(&active.session_token),
                Some(&active.initial_step_token),
            )
            .unwrap();

        // Call #2 spontaneously combusts!
        let err = mgr
            .validate_and_advance("cli-2", Some(&active.session_token), Some(&step2))
            .unwrap_err();
        assert_eq!(err.error_code, "E-6003");
    }
}
