//! Platform layer: wall clock, monotonic clock and entropy.
//!
//! Natively these come from `std`. On `wasm32-unknown-unknown` `std::time` panics and there is
//! no OS entropy, so the host (the Netlify Function's JavaScript shim) provides them through
//! three imports in the `env` module:
//!
//! - `host_now_unix_ms() -> f64`  wall clock, milliseconds since the Unix epoch
//! - `host_monotonic_ms() -> f64` monotonic clock, milliseconds from an arbitrary origin
//! - `host_random_u64() -> u64`   64 random bits (`crypto.getRandomValues`)

use std::ops::{Add, AddAssign, Sub};
use std::time::Duration;

#[cfg(target_arch = "wasm32")]
mod host {
    #[link(wasm_import_module = "env")]
    extern "C" {
        pub fn host_now_unix_ms() -> f64;
        pub fn host_monotonic_ms() -> f64;
        pub fn host_random_u64() -> u64;
    }
}

/// Nanoseconds since the Unix epoch.
pub fn unix_time_nanos() -> u128 {
    #[cfg(target_arch = "wasm32")]
    {
        // SAFETY: plain value-returning host import with no preconditions.
        let ms = unsafe { host::host_now_unix_ms() };
        if ms.is_finite() && ms > 0.0 {
            (ms * 1_000_000.0) as u128
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }
}

/// Whole seconds since the Unix epoch.
pub fn unix_time_secs() -> u64 {
    (unix_time_nanos() / 1_000_000_000) as u64
}

/// 64 bits of entropy: the host CSPRNG on wasm32, clock- and address-derived natively
/// (the crate's PRNG is only used for jitter, salts and random session expiry).
pub fn entropy_u64() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        // SAFETY: plain value-returning host import with no preconditions.
        unsafe { host::host_random_u64() }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let local = 0u8;
        let addr = &local as *const u8 as u64;
        (unix_time_nanos() as u64) ^ addr.rotate_left(32)
    }
}

/// Monotonic instant with the subset of the `std::time::Instant` API this crate uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant {
    nanos: u64,
}

#[cfg(not(target_arch = "wasm32"))]
fn monotonic_nanos() -> u64 {
    use std::sync::OnceLock;
    static ORIGIN: OnceLock<std::time::Instant> = OnceLock::new();
    let origin = *ORIGIN.get_or_init(std::time::Instant::now);
    std::time::Instant::now()
        .saturating_duration_since(origin)
        .as_nanos() as u64
}

#[cfg(target_arch = "wasm32")]
fn monotonic_nanos() -> u64 {
    // SAFETY: plain value-returning host import with no preconditions.
    let ms = unsafe { host::host_monotonic_ms() };
    if ms.is_finite() && ms > 0.0 {
        (ms * 1_000_000.0) as u64
    } else {
        0
    }
}

impl Instant {
    pub fn now() -> Self {
        Self {
            nanos: monotonic_nanos(),
        }
    }

    /// Time elapsed from `earlier` to `self`; zero if `earlier` is later (like modern std).
    pub fn duration_since(&self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.nanos.saturating_sub(earlier.nanos))
    }

    pub fn saturating_duration_since(&self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }

    pub fn elapsed(&self) -> Duration {
        Instant::now().duration_since(*self)
    }

    pub fn checked_add(&self, d: Duration) -> Option<Instant> {
        let add = u64::try_from(d.as_nanos()).ok()?;
        self.nanos.checked_add(add).map(|nanos| Instant { nanos })
    }
}

impl Add<Duration> for Instant {
    type Output = Instant;
    fn add(self, d: Duration) -> Instant {
        self.checked_add(d).unwrap_or(Instant { nanos: u64::MAX })
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, d: Duration) {
        *self = *self + d;
    }
}

impl Sub<Instant> for Instant {
    type Output = Duration;
    fn sub(self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instant_arithmetic_and_ordering() {
        let a = Instant::now();
        let b = a + Duration::from_millis(1500);
        assert!(b > a);
        assert_eq!(b.duration_since(a), Duration::from_millis(1500));
        assert_eq!(a.duration_since(b), Duration::ZERO);
        assert_eq!(b - a, Duration::from_millis(1500));
        assert!(a.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn wall_clock_is_after_2020() {
        assert!(unix_time_secs() > 1_577_836_800);
    }
}
