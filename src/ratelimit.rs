//! Hostile & Quirky Enterprise Rate Limiter.
//!
//! Combines multiple maddening rate-limiting anti-patterns:
//! 1. **Fibonacci Penalty Lockout**: Exceeding quota triggers a lockout of Fib(n) seconds
//!    (1, 1, 2, 3, 5, 8, 13, 21, 34...). **Retrying during a lockout advances `n` and resets the timer!**
//! 2. **Politeness Tax**: Sending malformed requests (bad JSON, missing BOM, bad SOAP) costs **2 tokens**
//!    instead of 1, punishing exploratory debugging.
//! 3. **Goldilocks Cadence**: Requests arriving *faster* than `min_request_gap_ms` are penalized as
//!    "Overly Eager Client", while waiting longer than `session_lease_ttl_secs` expires your
//!    **Two-Phase Mainframe Session Lease** (`SYN-SESSION` -> `ACK-SESSION`).
//! 4. **Lying `Retry-After` Headers**: Returns `Retry-After` in Roman numerals (or hex) while hiding
//!    the true wait time inside an XML comment `<!-- X-REAL-RETRY-MS: ... -->`.
//! 5. **Mainframe Batch Control Total**: Every 5th request from a client MUST supply
//!    `X-Batch-Control-Total: <luhn_check_digit(seq)>`.

use crate::config::ProxyConfig;
use crate::crypto::{hex_encode, luhn_check_digit, sha1};
use crate::platform::Instant;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct RateLimitRejection {
    pub enterprise_code: &'static str,
    pub message: String,
    pub remediation: &'static str,
    /// Misleading Retry-After header value (Roman numerals or hex).
    pub lying_retry_after: String,
    /// Actual remaining wait time in milliseconds (hidden in an XML comment).
    pub real_retry_ms: u64,
}

#[derive(Debug, Clone)]
struct ClientBucket {
    tokens: i64,
    last_refill: Instant,
    last_request: Option<Instant>,
    lockout_until: Option<Instant>,
    fib_index: usize,
    request_seq: u64,
    pending_syn_challenge: Option<(String, Instant)>,
    active_lease_token: Option<(String, Instant)>,
}

/// Upper bound on tracked clients before idle buckets are pruned (client keys come from
/// the client-supplied X-Client-Identity header, so a public deployment must bound them).
const MAX_TRACKED_CLIENTS: usize = 8192;
const IDLE_BUCKET_SECS: u64 = 600;

fn prune_idle_buckets(map: &mut HashMap<String, ClientBucket>, now: Instant) {
    if map.len() < MAX_TRACKED_CLIENTS {
        return;
    }
    map.retain(|_, b| {
        let last = b.last_request.unwrap_or(b.last_refill);
        let locked = b.lockout_until.map(|t| t > now).unwrap_or(false);
        locked || now.duration_since(last) < Duration::from_secs(IDLE_BUCKET_SECS)
    });
}

impl ClientBucket {
    fn new(initial_tokens: i64, now: Instant) -> Self {
        Self {
            tokens: initial_tokens,
            last_refill: now,
            last_request: None,
            lockout_until: None,
            fib_index: 0,
            request_seq: 0,
            pending_syn_challenge: None,
            active_lease_token: None,
        }
    }

    fn refill(&mut self, cfg: &ProxyConfig, now: Instant) {
        if cfg.token_refill_ms == 0 {
            return;
        }
        let elapsed_ms = now.duration_since(self.last_refill).as_millis() as u64;
        let gained = (elapsed_ms / cfg.token_refill_ms) as i64;
        if gained > 0 {
            self.tokens = (self.tokens + gained).min(cfg.initial_tokens);
            self.last_refill += Duration::from_millis((gained as u64) * cfg.token_refill_ms);
        }
    }
}

/// Thread-safe hostile rate limiter & two-phase mainframe session manager.
pub struct HostileRateLimiter {
    buckets: Mutex<HashMap<String, ClientBucket>>,
    cfg: ProxyConfig,
}

impl HostileRateLimiter {
    pub fn new(cfg: ProxyConfig) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            cfg,
        }
    }

    /// Phase 1 of Mainframe Session Handshake: `SYN-SESSION`.
    /// Issues a challenge ticket that must be echoed back with `ACK-SESSION`.
    pub fn handle_syn_session(&self, client_key: &str) -> String {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap();
        prune_idle_buckets(&mut map, now);
        let bucket = map
            .entry(client_key.to_string())
            .or_insert_with(|| ClientBucket::new(self.cfg.initial_tokens, now));

        let seed = format!(
            "SYN-{}-{}-{}",
            client_key,
            bucket.request_seq,
            now.elapsed().as_nanos()
        );
        let challenge = format!(
            "MAINFRAME-TICKET-{}",
            &hex_encode(&sha1(seed.as_bytes()))[..12]
        );
        bucket.pending_syn_challenge = Some((challenge.clone(), now));
        challenge
    }

    /// Phase 2 of Mainframe Session Handshake: `ACK-SESSION`.
    /// Validates the SYN ticket and activates a time-limited Mainframe Session Lease.
    pub fn handle_ack_session(
        &self,
        client_key: &str,
        ticket: &str,
    ) -> Result<String, RateLimitRejection> {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap();
        prune_idle_buckets(&mut map, now);
        let bucket = map
            .entry(client_key.to_string())
            .or_insert_with(|| ClientBucket::new(self.cfg.initial_tokens, now));

        let valid = match &bucket.pending_syn_challenge {
            Some((expected, issued_at)) => {
                expected == ticket && now.duration_since(*issued_at) <= Duration::from_secs(30)
            }
            None => false,
        };

        if !valid {
            return Err(RateLimitRejection {
                enterprise_code: "ESB-SESS-6001",
                message: "Invalid or expired SYN-SESSION challenge ticket during ACK-SESSION"
                    .to_string(),
                remediation:
                    "Initiate Phase 1 with header 'X-Mainframe-Handshake: SYN-SESSION' first.",
                lying_retry_after: to_roman(10),
                real_retry_ms: 500,
            });
        }

        let lease_seed = format!("LEASE-{}-{}", ticket, client_key);
        let lease = format!("LEASE-{}", &hex_encode(&sha1(lease_seed.as_bytes()))[..16]);
        bucket.pending_syn_challenge = None;
        bucket.active_lease_token = Some((lease.clone(), now));
        Ok(lease)
    }

    /// Enforce all rate-limiting & session lease rules before accepting an API invocation.
    /// Returns the client's incremented request sequence number on success.
    pub fn check_and_consume(
        &self,
        client_key: &str,
        lease_header: Option<&str>,
        batch_control_header: Option<&str>,
    ) -> Result<u64, RateLimitRejection> {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap();
        prune_idle_buckets(&mut map, now);
        let bucket = map
            .entry(client_key.to_string())
            .or_insert_with(|| ClientBucket::new(self.cfg.initial_tokens, now));

        // 1. Check Session Lease if required
        if self.cfg.require_session_lease {
            let lease_ok = match (&bucket.active_lease_token, lease_header) {
                (Some((active, issued_at)), Some(provided)) => {
                    active == provided
                        && now.duration_since(*issued_at)
                            <= Duration::from_secs(self.cfg.session_lease_ttl_secs)
                }
                _ => false,
            };
            if !lease_ok {
                return Err(RateLimitRejection {
                    enterprise_code: "ESB-SESS-6002",
                    message: "Missing or expired Mainframe Session Lease! Complete two-phase handshake (SYN-SESSION -> ACK-SESSION) before invoking APIs.".to_string(),
                    remediation: "Send X-Mainframe-Handshake: SYN-SESSION, then ACK-SESSION with the returned ticket, and pass X-Session-Lease.",
                    lying_retry_after: "0x0F".to_string(),
                    real_retry_ms: 100,
                });
            }
        }

        if !self.cfg.enable_rate_limiting {
            bucket.request_seq += 1;
            return Ok(bucket.request_seq);
        }

        bucket.refill(&self.cfg, now);

        // 2. Active Fibonacci Lockout — retrying during lockout ESCALATES the sentence!
        if let Some(until) = bucket.lockout_until {
            if now < until {
                bucket.fib_index = (bucket.fib_index + 1).min(12);
                let penalty_secs = fibonacci(bucket.fib_index);
                bucket.lockout_until = Some(now + Duration::from_secs(penalty_secs));
                return Err(RateLimitRejection {
                    enterprise_code: "ESB-RATE-4290",
                    message: format!(
                        "IMPATIENCE DETECTED! You retried during an active lockout. Your Fibonacci penalty has escalated to stage {} ({}s).",
                        bucket.fib_index, penalty_secs
                    ),
                    remediation: "Stop retrying early! Decode the hidden XML comment to find the true wait duration.",
                    lying_retry_after: to_roman(penalty_secs as u32),
                    real_retry_ms: penalty_secs * 1000,
                });
            } else {
                bucket.lockout_until = None;
            }
        }

        // 3. Goldilocks minimum gap check (too fast!)
        if self.cfg.min_request_gap_ms > 0 {
            if let Some(prev) = bucket.last_request {
                let elapsed_ms = now.duration_since(prev).as_millis() as u64;
                if elapsed_ms < self.cfg.min_request_gap_ms {
                    let wait_ms = self.cfg.min_request_gap_ms - elapsed_ms;
                    bucket.tokens -= 1;
                    return Err(RateLimitRejection {
                        enterprise_code: "ESB-RATE-4291",
                        message: format!(
                            "TOO FAST! Mainframe CICS region requires at least {}ms between consecutive invocations (arrived after {}ms).",
                            self.cfg.min_request_gap_ms, elapsed_ms
                        ),
                        remediation: "Introduce deliberate client-side sleep between calls.",
                        lying_retry_after: format!("0x{:02X}", (wait_ms / 1000).max(1)),
                        real_retry_ms: wait_ms,
                    });
                }
            }
        }

        // 4. Token bucket check -> triggers Fibonacci lockout when depleted
        if bucket.tokens <= 0 {
            bucket.fib_index = (bucket.fib_index + 1).min(12);
            let penalty_secs = fibonacci(bucket.fib_index);
            bucket.lockout_until = Some(now + Duration::from_secs(penalty_secs));
            return Err(RateLimitRejection {
                enterprise_code: "ESB-RATE-4292",
                message: format!(
                    "QUOTA EXHAUSTED! Entering Fibonacci Penalty Lockout stage {} ({}s). Retrying before expiry will increase your penalty.",
                    bucket.fib_index, penalty_secs
                ),
                remediation: "Wait for the Fibonacci lockout to clear, and avoid malformed requests which incur a 2x Politeness Tax.",
                lying_retry_after: to_roman(penalty_secs as u32),
                real_retry_ms: penalty_secs * 1000,
            });
        }

        // 5. Every 5th request requires a Mainframe Batch Control Total (Luhn check digit of sequence)
        let next_seq = bucket.request_seq + 1;
        if next_seq % 5 == 0 {
            let expected = luhn_check_digit(next_seq).to_string();
            if batch_control_header.map(str::trim) != Some(expected.as_str()) {
                return Err(RateLimitRejection {
                    enterprise_code: "ESB-BATCH-4295",
                    message: format!(
                        "Every 5th request (seq #{}) MUST include header 'X-Batch-Control-Total' equal to the Luhn check digit of your sequence number.",
                        next_seq
                    ),
                    remediation: "Compute luhn_check_digit(request_sequence) and supply X-Batch-Control-Total.",
                    lying_retry_after: "I".to_string(),
                    real_retry_ms: self.cfg.min_request_gap_ms,
                });
            }
        }

        bucket.tokens -= 1;
        bucket.last_request = Some(now);
        bucket.request_seq = next_seq;
        // Slowly forgive Fibonacci index on polite valid requests
        if bucket.fib_index > 0 {
            bucket.fib_index -= 1;
        }
        Ok(next_seq)
    }

    /// Deduct an extra "Politeness Tax" token when a client sends a malformed request
    /// (e.g., standard valid JSON, missing BOM, or invalid SOAP).
    pub fn charge_politeness_tax(&self, client_key: &str) {
        if !self.cfg.enable_rate_limiting {
            return;
        }
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap();
        prune_idle_buckets(&mut map, now);
        let bucket = map
            .entry(client_key.to_string())
            .or_insert_with(|| ClientBucket::new(self.cfg.initial_tokens, now));
        bucket.tokens -= 1;
    }
}

pub fn fibonacci(n: usize) -> u64 {
    match n {
        0 => 1,
        1 => 1,
        _ => {
            let mut a = 1u64;
            let mut b = 1u64;
            for _ in 2..=n {
                let next = a.saturating_add(b);
                a = b;
                b = next;
            }
            b
        }
    }
}

/// Convert a positive integer (1..=3999) into Roman numerals.
pub fn to_roman(mut n: u32) -> String {
    if n == 0 {
        return "NULLA".to_string();
    }
    const MAP: &[(u32, &str)] = &[
        (1000, "M"),
        (900, "CM"),
        (500, "D"),
        (400, "CD"),
        (100, "C"),
        (90, "XC"),
        (50, "L"),
        (40, "XL"),
        (10, "X"),
        (9, "IX"),
        (5, "V"),
        (4, "IV"),
        (1, "I"),
    ];
    let mut out = String::new();
    for &(val, sym) in MAP {
        while n >= val {
            out.push_str(sym);
            n -= val;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fibonacci_and_roman_helpers() {
        assert_eq!(fibonacci(1), 1);
        assert_eq!(fibonacci(2), 2);
        assert_eq!(fibonacci(3), 3);
        assert_eq!(fibonacci(4), 5);
        assert_eq!(fibonacci(5), 8);
        assert_eq!(to_roman(2026), "MMXXVI");
        assert_eq!(to_roman(13), "XIII");
    }

    #[test]
    fn session_handshake_and_fibonacci_escalation() {
        let mut cfg = ProxyConfig::default();
        cfg.require_session_lease = true;
        cfg.initial_tokens = 1;
        cfg.min_request_gap_ms = 0;
        cfg.token_refill_ms = 60_000;
        let rl = HostileRateLimiter::new(cfg);

        // Without lease -> rejected
        let rej = rl.check_and_consume("127.0.0.1", None, None).unwrap_err();
        assert_eq!(rej.enterprise_code, "ESB-SESS-6002");

        // SYN -> ACK -> Lease
        let ticket = rl.handle_syn_session("127.0.0.1");
        let lease = rl.handle_ack_session("127.0.0.1", &ticket).unwrap();

        // First call succeeds (consumes last token)
        assert_eq!(
            rl.check_and_consume("127.0.0.1", Some(&lease), None)
                .unwrap(),
            1
        );

        // Second call triggers Fibonacci stage 1 (1s)
        let rej1 = rl
            .check_and_consume("127.0.0.1", Some(&lease), None)
            .unwrap_err();
        assert_eq!(rej1.enterprise_code, "ESB-RATE-4292");
        assert_eq!(rej1.real_retry_ms, 1000);

        // Retrying immediately during lockout escalates to stage 2 (2s)!
        let rej2 = rl
            .check_and_consume("127.0.0.1", Some(&lease), None)
            .unwrap_err();
        assert_eq!(rej2.enterprise_code, "ESB-RATE-4290");
        assert_eq!(rej2.real_retry_ms, 2000);
    }
}
