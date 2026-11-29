//! Quantum-Resistant Enterprise TLS (`PQ-TLS`) Transport & Edge Policy Engine.
//!
//! Provides two real, zero-dependency Post-Quantum TLS layers:
//!
//! 1. **Native Lattice PQ-TLS (`NativeLatticeTls`)**:
//!    A genuine pure-Rust Ring-LWE Key Encapsulation Mechanism (KEM) over
//!    $\mathbb{Z}_{3329}[X]/(X^{256} + 1)$ (using FIPS 203 ML-KEM's exact modulus $q = 3329$ and
//!    polynomial degree $n = 256$ with deterministic zero-failure ternary noise bounds), wrapped in
//!    a TLS 1.3-style handshake & Encrypt-then-MAC record layer (`SHA-256-CTR` + `HMAC-SHA256` with
//!    64-bit monotonic sequence numbers).
//!
//! 2. **Reverse-Proxy / Edge PQC Policy (`EdgeTlsPolicy`)**:
//!    Inspects TLS terminator metadata headers (`X-TLS-Version`, `X-TLS-Key-Exchange`,
//!    `X-Quantum-Readiness-Pledge`, optional `X-PQC-Client-Cert-Alg`) and brutally rejects
//!    classical-only key exchanges (`X25519`, `P-256`, `RSA`) with catalog code `E-2501`!

use crate::config::{PqSuite, PqTlsMode, ProxyConfig};
use crate::crypto::{constant_time_eq, hmac_sha256, sha256, FastPrng};
use crate::protocol::RawHttpRequest;
use std::io::{self, Read, Write};
use std::net::TcpStream;

pub const PQ_MODULUS: i32 = 3329; // Exact FIPS 203 ML-KEM prime modulus q = 3329
pub const PQ_DEGREE: usize = 256; // Exact FIPS 203 ML-KEM ring degree n = 256
pub const PQ_HALF_Q: i32 = 1665; // floor((q + 1) / 2)

pub const REC_HANDSHAKE: u8 = 0x16;
pub const REC_APP_DATA: u8 = 0x17;
pub const REC_ALERT: u8 = 0x15;
pub const TLS_1_3_WIRE_VER: [u8; 2] = [0x03, 0x04];

pub const REQUIRED_PQ_ALPN: &str = "http/1.0-cobol-pqc";
pub const REQUIRED_QUANTUM_PLEDGE: &str = "HARVEST-NOW-DECRYPT-NEVER-1999";

pub const ACCEPTED_EDGE_PQC_GROUPS: &[&str] = &[
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "MLKEM1024",
    "X25519Kyber768Draft00",
    "RLWE-MLKEM256-ENTERPRISE",
];

#[derive(Debug, Clone)]
pub struct PqTlsError {
    pub catalog_code: &'static str,
    pub detail: String,
}

impl PqTlsError {
    fn new(catalog_code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            catalog_code,
            detail: detail.into(),
        }
    }
}

// ============================================================================
// Ring-LWE / ML-KEM-Style Polynomial Arithmetic over Z_3329[X]/(X^256 + 1)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poly {
    pub coeffs: [i32; PQ_DEGREE],
}

impl Poly {
    pub fn zero() -> Self {
        Self {
            coeffs: [0; PQ_DEGREE],
        }
    }

    /// Deterministically expand a 32-byte seed into a uniform polynomial in Z_q using SHA-256 XOF.
    pub fn from_seed_uniform(seed: &[u8; 32]) -> Self {
        let mut coeffs = [0i32; PQ_DEGREE];
        let mut idx = 0usize;
        let mut counter = 0u32;
        while idx < PQ_DEGREE {
            let mut input = [0u8; 36];
            input[..32].copy_from_slice(seed);
            input[32..36].copy_from_slice(&counter.to_be_bytes());
            let block = sha256(&input);
            for pair in block.chunks_exact(2) {
                if idx >= PQ_DEGREE {
                    break;
                }
                let val = (u16::from_le_bytes([pair[0], pair[1]]) & 0x0FFF) as i32;
                if val < PQ_MODULUS {
                    coeffs[idx] = val;
                    idx += 1;
                }
            }
            counter += 1;
        }
        Self { coeffs }
    }

    /// Sample a small ternary error/secret polynomial with coefficients in `{-1, 0, 1}`.
    /// Worst-case Ring-LWE decryption noise across `n = 256` is `2*256 + 1 = 513 < 832 = q/4`,
    /// guaranteeing 100% zero-failure decapsulation!
    pub fn sample_ternary(prng: &mut FastPrng) -> Self {
        let mut coeffs = [0i32; PQ_DEGREE];
        for c in &mut coeffs {
            let r = (prng.next_u64() % 3) as i32;
            *c = r - 1; // -1, 0, or +1
        }
        Self { coeffs }
    }

    pub fn add(&self, other: &Self) -> Self {
        let mut out = [0i32; PQ_DEGREE];
        for i in 0..PQ_DEGREE {
            out[i] = (self.coeffs[i] + other.coeffs[i]).rem_euclid(PQ_MODULUS);
        }
        Self { coeffs: out }
    }

    pub fn sub(&self, other: &Self) -> Self {
        let mut out = [0i32; PQ_DEGREE];
        for i in 0..PQ_DEGREE {
            out[i] = (self.coeffs[i] - other.coeffs[i]).rem_euclid(PQ_MODULUS);
        }
        Self { coeffs: out }
    }

    /// Negacyclic polynomial multiplication in Z_3329[X]/(X^256 + 1).
    pub fn mul_negacyclic(&self, other: &Self) -> Self {
        let mut acc = [0i64; PQ_DEGREE];
        for i in 0..PQ_DEGREE {
            let ai = self.coeffs[i] as i64;
            if ai == 0 {
                continue;
            }
            for j in 0..PQ_DEGREE {
                let prod = ai * (other.coeffs[j] as i64);
                let k = i + j;
                if k < PQ_DEGREE {
                    acc[k] += prod;
                } else {
                    acc[k - PQ_DEGREE] -= prod; // X^256 == -1
                }
            }
        }
        let mut out = [0i32; PQ_DEGREE];
        for i in 0..PQ_DEGREE {
            out[i] = (acc[i].rem_euclid(PQ_MODULUS as i64)) as i32;
        }
        Self { coeffs: out }
    }

    pub fn encode_bytes(&self) -> [u8; PQ_DEGREE * 2] {
        let mut buf = [0u8; PQ_DEGREE * 2];
        for i in 0..PQ_DEGREE {
            let v = (self.coeffs[i].rem_euclid(PQ_MODULUS)) as u16;
            buf[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        buf
    }

    pub fn decode_bytes(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != PQ_DEGREE * 2 {
            return Err(format!(
                "Expected {} polynomial bytes, got {}",
                PQ_DEGREE * 2,
                buf.len()
            ));
        }
        let mut coeffs = [0i32; PQ_DEGREE];
        for i in 0..PQ_DEGREE {
            let v = u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]) as i32;
            coeffs[i] = v.rem_euclid(PQ_MODULUS);
        }
        Ok(Self { coeffs })
    }
}

/// Ring-LWE KEM Keypair.
pub struct LatticeKeypair {
    pub seed_a: [u8; 32],
    pub secret_s: Poly,
    pub public_t: Poly,
}

impl LatticeKeypair {
    pub fn generate(prng: &mut FastPrng) -> Self {
        let mut seed_a = [0u8; 32];
        for chunk in seed_a.chunks_exact_mut(8) {
            chunk.copy_from_slice(&prng.next_u64().to_le_bytes());
        }
        let a = Poly::from_seed_uniform(&seed_a);
        let s = Poly::sample_ternary(prng);
        let e = Poly::sample_ternary(prng);
        let t = a.mul_negacyclic(&s).add(&e);
        Self {
            seed_a,
            secret_s: s,
            public_t: t,
        }
    }

    /// Decapsulate ciphertext `(u, v)` to recover the 32-byte shared secret.
    pub fn decapsulate(&self, u_bytes: &[u8], v_bytes: &[u8]) -> Result<[u8; 32], String> {
        let u = Poly::decode_bytes(u_bytes)?;
        let v = Poly::decode_bytes(v_bytes)?;
        let w = v.sub(&self.secret_s.mul_negacyclic(&u));
        let mut msg = [0u8; 32];
        for i in 0..PQ_DEGREE {
            let coeff = w.coeffs[i].rem_euclid(PQ_MODULUS);
            // Closer to q/2 (1665) -> bit 1; closer to 0 -> bit 0
            let dist_half = (coeff - PQ_HALF_Q).abs();
            let dist_zero = coeff.min(PQ_MODULUS - coeff);
            if dist_half < dist_zero {
                msg[i / 8] |= 1 << (i % 8);
            }
        }
        Ok(derive_kem_shared_secret(&msg, u_bytes, v_bytes))
    }
}

/// Client-side Ring-LWE encapsulation against server public key `(seed_a, t_bytes)`.
/// Returns `(u_bytes, v_bytes, shared_secret)`.
pub fn lattice_encapsulate(
    seed_a: &[u8; 32],
    t_bytes: &[u8],
    prng: &mut FastPrng,
) -> Result<([u8; PQ_DEGREE * 2], [u8; PQ_DEGREE * 2], [u8; 32]), String> {
    let a = Poly::from_seed_uniform(seed_a);
    let t = Poly::decode_bytes(t_bytes)?;
    let r = Poly::sample_ternary(prng);
    let e1 = Poly::sample_ternary(prng);
    let e2 = Poly::sample_ternary(prng);

    let mut msg = [0u8; 32];
    for chunk in msg.chunks_exact_mut(8) {
        chunk.copy_from_slice(&prng.next_u64().to_le_bytes());
    }
    let mut encoded_m = Poly::zero();
    for i in 0..PQ_DEGREE {
        if ((msg[i / 8] >> (i % 8)) & 1) == 1 {
            encoded_m.coeffs[i] = PQ_HALF_Q;
        }
    }

    let u = a.mul_negacyclic(&r).add(&e1);
    let v = t.mul_negacyclic(&r).add(&e2).add(&encoded_m);
    let u_bytes = u.encode_bytes();
    let v_bytes = v.encode_bytes();
    let shared = derive_kem_shared_secret(&msg, &u_bytes, &v_bytes);
    Ok((u_bytes, v_bytes, shared))
}

fn derive_kem_shared_secret(msg: &[u8; 32], u_bytes: &[u8], v_bytes: &[u8]) -> [u8; 32] {
    let mut ct_buf = Vec::with_capacity(u_bytes.len() + v_bytes.len());
    ct_buf.extend_from_slice(u_bytes);
    ct_buf.extend_from_slice(v_bytes);
    let ct_hash = sha256(&ct_buf);
    let mut pre = [0u8; 64];
    pre[..32].copy_from_slice(msg);
    pre[32..64].copy_from_slice(&ct_hash);
    sha256(&pre)
}

// ============================================================================
// PQ-TLS Record Framing & Authenticated Stream Encryption (SHA-256-CTR + HMAC-SHA256)
// ============================================================================

fn write_record(
    stream: &mut TcpStream,
    rec_type: u8,
    suite_id: u16,
    payload: &[u8],
) -> io::Result<()> {
    let mut hdr = [0u8; 9];
    hdr[0] = rec_type;
    hdr[1..3].copy_from_slice(&TLS_1_3_WIRE_VER);
    hdr[3..5].copy_from_slice(&suite_id.to_be_bytes());
    hdr[5..9].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&hdr)?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_record(stream: &mut TcpStream) -> io::Result<(u8, u16, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr)?;
    if hdr[1..3] != TLS_1_3_WIRE_VER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid PQ-TLS wire version (expected TLS 1.3 0x0304)",
        ));
    }
    let rec_type = hdr[0];
    let suite_id = u16::from_be_bytes([hdr[3], hdr[4]]);
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    if len > 8 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PQ-TLS record exceeds 8 MiB safety limit",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok((rec_type, suite_id, payload))
}

fn xor_sha256_ctr(key: &[u8; 32], seq: u64, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut block_idx = 0u32;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut ctr_in = [0u8; 44];
        ctr_in[..32].copy_from_slice(key);
        ctr_in[32..40].copy_from_slice(&seq.to_be_bytes());
        ctr_in[40..44].copy_from_slice(&block_idx.to_be_bytes());
        let ks = sha256(&ctr_in);
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            out[offset + i] = data[offset + i] ^ ks[i];
        }
        offset += take;
        block_idx += 1;
    }
    out
}

fn derive_directional_keys(
    shared_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    let derive = |label: &[u8]| -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + 32 + label.len());
        buf.extend_from_slice(shared_secret);
        buf.extend_from_slice(transcript_hash);
        buf.extend_from_slice(label);
        sha256(&buf)
    };
    (
        derive(b"c2s-enc"),
        derive(b"c2s-mac"),
        derive(b"s2c-enc"),
        derive(b"s2c-mac"),
    )
}

/// Encrypted, Authenticated Post-Quantum TLS Stream implementing `std::io::Read` & `std::io::Write`.
pub struct PqTlsStream {
    inner: TcpStream,
    suite_id: u16,
    read_enc_key: [u8; 32],
    read_mac_key: [u8; 32],
    write_enc_key: [u8; 32],
    write_mac_key: [u8; 32],
    read_seq: u64,
    write_seq: u64,
    read_buf: Vec<u8>,
    read_pos: usize,
    pub negotiated_suite: PqSuite,
}

impl PqTlsStream {
    /// Server-side Post-Quantum Lattice TLS Handshake.
    pub fn accept(mut stream: TcpStream, required_suite: PqSuite) -> io::Result<Self> {
        let mut prng = FastPrng::from_entropy(0x9077_1337_C0B0);

        // 1. Receive PQ-ClientHello: [suite_id: u16, client_random: 32B, alpn_len: u16, alpn_bytes]
        let (rtype, offered_suite_id, ch_payload) = read_record(&mut stream)?;
        if rtype != REC_HANDSHAKE || ch_payload.len() < 36 {
            let _ = write_record(
                &mut stream,
                REC_ALERT,
                0,
                b"E-2503: Expected PQ-ClientHello",
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Expected PQ-ClientHello handshake record (did you send plaintext HTTP to a PQ-TLS listener?)",
            ));
        }
        if offered_suite_id != required_suite.wire_id() {
            let _ = write_record(
                &mut stream,
                REC_ALERT,
                required_suite.wire_id(),
                b"E-2502: PQ suite mismatch",
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "PQ-TLS suite mismatch: got 0x{:04X}, required 0x{:04X} ({})",
                    offered_suite_id,
                    required_suite.wire_id(),
                    required_suite.canonical_name()
                ),
            ));
        }
        let alpn_len = u16::from_be_bytes([ch_payload[34], ch_payload[35]]) as usize;
        if ch_payload.len() < 36 + alpn_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Truncated PQ-ClientHello ALPN",
            ));
        }
        let alpn = std::str::from_utf8(&ch_payload[36..36 + alpn_len]).unwrap_or("");
        if alpn != REQUIRED_PQ_ALPN {
            let _ = write_record(
                &mut stream,
                REC_ALERT,
                offered_suite_id,
                b"E-2502: Bad ALPN",
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "PQ-TLS ALPN '{}' rejected; required '{}'",
                    alpn, REQUIRED_PQ_ALPN
                ),
            ));
        }

        // 2. Generate ephemeral Ring-LWE keypair and send PQ-ServerHello + PQ-KeyShare
        let kp = LatticeKeypair::generate(&mut prng);
        let mut server_random = [0u8; 32];
        for chunk in server_random.chunks_exact_mut(8) {
            chunk.copy_from_slice(&prng.next_u64().to_le_bytes());
        }
        let t_bytes = kp.public_t.encode_bytes();
        let mut sh_payload = Vec::with_capacity(32 + 32 + t_bytes.len());
        sh_payload.extend_from_slice(&server_random);
        sh_payload.extend_from_slice(&kp.seed_a);
        sh_payload.extend_from_slice(&t_bytes);
        write_record(&mut stream, REC_HANDSHAKE, offered_suite_id, &sh_payload)?;

        // 3. Receive PQ-ClientKeyExchange + PQ-Finished: [u: 512B, v: 512B, client_finished_mac: 32B]
        let (rtype2, _, cke_payload) = read_record(&mut stream)?;
        if rtype2 != REC_HANDSHAKE || cke_payload.len() != (PQ_DEGREE * 4 + 32) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid PQ-ClientKeyExchange length",
            ));
        }
        let u_bytes = &cke_payload[0..PQ_DEGREE * 2];
        let v_bytes = &cke_payload[PQ_DEGREE * 2..PQ_DEGREE * 4];
        let client_fin = &cke_payload[PQ_DEGREE * 4..];

        let shared_secret = kp
            .decapsulate(u_bytes, v_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let mut transcript =
            Vec::with_capacity(ch_payload.len() + sh_payload.len() + PQ_DEGREE * 4);
        transcript.extend_from_slice(&ch_payload);
        transcript.extend_from_slice(&sh_payload);
        transcript.extend_from_slice(u_bytes);
        transcript.extend_from_slice(v_bytes);
        let transcript_hash = sha256(&transcript);

        let expected_cfin = hmac_sha256(&shared_secret, &transcript_hash);
        if !constant_time_eq(client_fin, &expected_cfin) {
            let _ = write_record(
                &mut stream,
                REC_ALERT,
                offered_suite_id,
                b"E-2503: Bad ClientFinished",
            );
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "PQ-TLS ClientFinished lattice transcript verification failed",
            ));
        }

        // 4. Send PQ-ServerFinished
        let mut sfin_in = [0u8; 39];
        sfin_in[..32].copy_from_slice(&transcript_hash);
        sfin_in[32..39].copy_from_slice(b"SRV-FIN");
        let server_fin = hmac_sha256(&shared_secret, &sfin_in);
        write_record(&mut stream, REC_HANDSHAKE, offered_suite_id, &server_fin)?;

        let (c2s_enc, c2s_mac, s2c_enc, s2c_mac) =
            derive_directional_keys(&shared_secret, &transcript_hash);

        Ok(Self {
            inner: stream,
            suite_id: offered_suite_id,
            read_enc_key: c2s_enc,
            read_mac_key: c2s_mac,
            write_enc_key: s2c_enc,
            write_mac_key: s2c_mac,
            read_seq: 0,
            write_seq: 0,
            read_buf: Vec::new(),
            read_pos: 0,
            negotiated_suite: required_suite,
        })
    }

    /// Client-side Post-Quantum Lattice TLS Handshake.
    pub fn connect(mut stream: TcpStream, suite: PqSuite) -> io::Result<Self> {
        let mut prng = FastPrng::from_entropy(0xC11E_0719_9900);
        let suite_id = suite.wire_id();

        // 1. Send PQ-ClientHello
        let mut client_random = [0u8; 32];
        for chunk in client_random.chunks_exact_mut(8) {
            chunk.copy_from_slice(&prng.next_u64().to_le_bytes());
        }
        let alpn = REQUIRED_PQ_ALPN.as_bytes();
        let mut ch_payload = Vec::with_capacity(36 + alpn.len());
        ch_payload.extend_from_slice(&suite_id.to_be_bytes());
        ch_payload.extend_from_slice(&client_random);
        ch_payload.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
        ch_payload.extend_from_slice(alpn);
        write_record(&mut stream, REC_HANDSHAKE, suite_id, &ch_payload)?;

        // 2. Receive PQ-ServerHello + PQ-KeyShare
        let (rtype, _, sh_payload) = read_record(&mut stream)?;
        if rtype != REC_HANDSHAKE || sh_payload.len() != 64 + PQ_DEGREE * 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected server response during PQ-TLS handshake",
            ));
        }
        let mut seed_a = [0u8; 32];
        seed_a.copy_from_slice(&sh_payload[32..64]);
        let t_bytes = &sh_payload[64..];

        // 3. Encapsulate shared secret via Ring-LWE & send PQ-ClientKeyExchange + ClientFinished
        let (u_bytes, v_bytes, shared_secret) = lattice_encapsulate(&seed_a, t_bytes, &mut prng)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let mut transcript =
            Vec::with_capacity(ch_payload.len() + sh_payload.len() + PQ_DEGREE * 4);
        transcript.extend_from_slice(&ch_payload);
        transcript.extend_from_slice(&sh_payload);
        transcript.extend_from_slice(&u_bytes);
        transcript.extend_from_slice(&v_bytes);
        let transcript_hash = sha256(&transcript);
        let client_fin = hmac_sha256(&shared_secret, &transcript_hash);

        let mut cke_payload = Vec::with_capacity(PQ_DEGREE * 4 + 32);
        cke_payload.extend_from_slice(&u_bytes);
        cke_payload.extend_from_slice(&v_bytes);
        cke_payload.extend_from_slice(&client_fin);
        write_record(&mut stream, REC_HANDSHAKE, suite_id, &cke_payload)?;

        // 4. Verify PQ-ServerFinished
        let (rtype2, _, sfin_payload) = read_record(&mut stream)?;
        if rtype2 != REC_HANDSHAKE || sfin_payload.len() != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Missing PQ-ServerFinished",
            ));
        }
        let mut sfin_in = [0u8; 39];
        sfin_in[..32].copy_from_slice(&transcript_hash);
        sfin_in[32..39].copy_from_slice(b"SRV-FIN");
        let expected_sfin = hmac_sha256(&shared_secret, &sfin_in);
        if !constant_time_eq(&sfin_payload, &expected_sfin) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "PQ-TLS ServerFinished verification failed",
            ));
        }

        let (c2s_enc, c2s_mac, s2c_enc, s2c_mac) =
            derive_directional_keys(&shared_secret, &transcript_hash);

        Ok(Self {
            inner: stream,
            suite_id,
            read_enc_key: s2c_enc,
            read_mac_key: s2c_mac,
            write_enc_key: c2s_enc,
            write_mac_key: c2s_mac,
            read_seq: 0,
            write_seq: 0,
            read_buf: Vec::new(),
            read_pos: 0,
            negotiated_suite: suite,
        })
    }

    pub fn shutdown_write(&self) {
        let _ = self.inner.shutdown(std::net::Shutdown::Write);
    }
}

impl Read for PqTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read_pos < self.read_buf.len() {
            let avail = self.read_buf.len() - self.read_pos;
            let take = avail.min(buf.len());
            buf[..take].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
            self.read_pos += take;
            return Ok(take);
        }

        let (rtype, _, payload) = match read_record(&mut self.inner) {
            Ok(v) => v,
            Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
            Err(e) => return Err(e),
        };
        if rtype == REC_ALERT {
            return Ok(0);
        }
        if rtype != REC_APP_DATA || payload.len() < 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Corrupted PQ-TLS application data record",
            ));
        }

        let ct_len = payload.len() - 32;
        let ct = &payload[..ct_len];
        let tag = &payload[ct_len..];

        let mut mac_in = Vec::with_capacity(8 + ct.len());
        mac_in.extend_from_slice(&self.read_seq.to_be_bytes());
        mac_in.extend_from_slice(ct);
        let expected_tag = hmac_sha256(&self.read_mac_key, &mac_in);
        if !constant_time_eq(tag, &expected_tag) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PQ-TLS record HMAC-SHA256 authentication failed (tampering detected)",
            ));
        }

        let pt = xor_sha256_ctr(&self.read_enc_key, self.read_seq, ct);
        self.read_seq += 1;
        self.read_buf = pt;
        self.read_pos = 0;

        let take = self.read_buf.len().min(buf.len());
        buf[..take].copy_from_slice(&self.read_buf[..take]);
        self.read_pos = take;
        Ok(take)
    }
}

impl Write for PqTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // Frame in <=16 KiB TLS records
        for chunk in buf.chunks(16 * 1024) {
            let ct = xor_sha256_ctr(&self.write_enc_key, self.write_seq, chunk);
            let mut mac_in = Vec::with_capacity(8 + ct.len());
            mac_in.extend_from_slice(&self.write_seq.to_be_bytes());
            mac_in.extend_from_slice(&ct);
            let tag = hmac_sha256(&self.write_mac_key, &mac_in);
            let mut payload = Vec::with_capacity(ct.len() + 32);
            payload.extend_from_slice(&ct);
            payload.extend_from_slice(&tag);
            write_record(&mut self.inner, REC_APP_DATA, self.suite_id, &payload)?;
            self.write_seq += 1;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ============================================================================
// Edge / Reverse-Proxy Post-Quantum TLS Policy Validator
// ============================================================================

/// Enforce Post-Quantum TLS edge/terminator headers when `EdgePolicy` or `HybridDual` is active.
pub fn validate_edge_pqc_policy(
    req: &RawHttpRequest,
    cfg: &ProxyConfig,
    was_native_pqtls: bool,
) -> Result<Vec<String>, PqTlsError> {
    match cfg.pq_tls_mode {
        PqTlsMode::Disabled => Ok(Vec::new()),
        PqTlsMode::NativeLattice => {
            if !was_native_pqtls {
                return Err(PqTlsError::new(
                    "E-2503",
                    "Native Post-Quantum Lattice TLS tunnel required",
                ));
            }
            Ok(vec!["W-250".to_string()])
        }
        PqTlsMode::EdgePolicy | PqTlsMode::HybridDual => {
            if cfg.pq_tls_mode == PqTlsMode::HybridDual && !was_native_pqtls {
                return Err(PqTlsError::new(
                    "E-2503",
                    "HybridDual PQ-TLS requires native Ring-LWE lattice tunnel in addition to edge PQC headers",
                ));
            }
            let tls_ver = req.header("X-TLS-Version").unwrap_or("").trim();
            if tls_ver != "TLSv1.3" {
                return Err(PqTlsError::new(
                    "E-2501",
                    format!(
                        "Pre-Quantum TLS version '{}' rejected! Require 'X-TLS-Version: TLSv1.3' with hybrid ML-KEM key exchange.",
                        tls_ver
                    ),
                ));
            }
            let kex = req.header("X-TLS-Key-Exchange").unwrap_or("").trim();
            if !ACCEPTED_EDGE_PQC_GROUPS
                .iter()
                .any(|g| g.eq_ignore_ascii_case(kex))
            {
                return Err(PqTlsError::new(
                    "E-2501",
                    format!(
                        "Classical key exchange '{}' is vulnerable to Shor's algorithm! Negotiate one of {:?} in X-TLS-Key-Exchange.",
                        kex, ACCEPTED_EDGE_PQC_GROUPS
                    ),
                ));
            }
            let pledge = req
                .header("X-Quantum-Readiness-Pledge")
                .unwrap_or("")
                .trim();
            if pledge != REQUIRED_QUANTUM_PLEDGE {
                return Err(PqTlsError::new(
                    "E-2504",
                    format!(
                        "Missing mandatory header 'X-Quantum-Readiness-Pledge: {}'",
                        REQUIRED_QUANTUM_PLEDGE
                    ),
                ));
            }
            Ok(vec!["W-250".to_string()])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn ring_lwe_kem_zero_failure_roundtrip() {
        let mut prng = FastPrng::from_entropy(42);
        for _ in 0..16 {
            let kp = LatticeKeypair::generate(&mut prng);
            let t_bytes = kp.public_t.encode_bytes();
            let (u, v, cli_secret) = lattice_encapsulate(&kp.seed_a, &t_bytes, &mut prng).unwrap();
            let srv_secret = kp.decapsulate(&u, &v).unwrap();
            assert_eq!(cli_secret, srv_secret);
        }
    }

    #[test]
    fn native_pqtls_stream_encrypted_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut tls = PqTlsStream::accept(tcp, PqSuite::MlKemRlwe256).unwrap();
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"HELLO QUANTUM MAINFRAME");
            tls.write_all(b"ACK-PQC-1999").unwrap();
            tls.flush().unwrap();
        });

        let tcp_cli = TcpStream::connect(addr).unwrap();
        let mut cli = PqTlsStream::connect(tcp_cli, PqSuite::MlKemRlwe256).unwrap();
        cli.write_all(b"HELLO QUANTUM MAINFRAME").unwrap();
        cli.flush().unwrap();
        let mut resp = [0u8; 64];
        let n = cli.read(&mut resp).unwrap();
        assert_eq!(&resp[..n], b"ACK-PQC-1999");

        srv.join().unwrap();
    }
}
