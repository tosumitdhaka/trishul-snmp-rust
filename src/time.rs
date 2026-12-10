//! Clock + Rng traits, System impls (seams)
//!
//! Two tiny traits, `Arc<dyn _>`-injected and defaulted in every config,
//! replacing the monkeypatch surfaces of the Python test suite
//! (docs/architecture.md §7).

use std::cell::Cell;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A monotonic/unix time source. Consumed where monotonic values fold into
/// protocol state (engine-time anchors, replay windows, drop-log rate limits).
pub trait Clock: Send + Sync {
    /// Seconds elapsed since an arbitrary, monotonic anchor.
    fn monotonic(&self) -> Duration;
    /// Unix seconds.
    fn unix(&self) -> u64;
}

/// The production clock: real monotonic time (anchored at first use) and the
/// system wall clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn monotonic(&self) -> Duration {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed()
    }

    fn unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

/// A random-byte source. Consumed for request ids, USM salts, and simulation
/// rules.
pub trait Rng: Send + Sync {
    /// Fills `buf` with random bytes.
    fn fill_bytes(&self, buf: &mut [u8]);
}

/// The production RNG: the OS CSPRNG via `getrandom`.
pub struct SystemRng;

impl Rng for SystemRng {
    fn fill_bytes(&self, buf: &mut [u8]) {
        fill_system_random(buf);
    }
}

/// OS CSPRNG bytes via `getrandom` on every platform (no per-call
/// `/dev/urandom` file opens and no non-CSPRNG fallback).
fn fill_system_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("SystemRng: OS CSPRNG failed");
}

/// Fast, OS-seeded thread-local PRNG (xorshift64*) for non-secret values such
/// as request IDs and RFC 3826 AES salts.
pub struct FastRng;

impl Rng for FastRng {
    fn fill_bytes(&self, buf: &mut [u8]) {
        fill_fast_random(buf);
    }
}

/// Fills `buf` from a thread-local xorshift64* generator seeded once per thread
/// from `getrandom::u64()`.
pub fn fill_fast_random(buf: &mut [u8]) {
    thread_local! {
        static STATE: Cell<u64> = Cell::new({
            let seed = getrandom::u64().expect("FastRng: OS CSPRNG seed failed");
            if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed }
        });
    }

    STATE.with(|cell| {
        let mut x = cell.get();
        for chunk in buf.chunks_mut(8) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let bits = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            chunk.copy_from_slice(&bits[..chunk.len()]);
        }
        cell.set(x);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_monotonic_and_unix_are_sane() {
        let clock = SystemClock;
        let t1 = clock.monotonic();
        let t2 = clock.monotonic();
        assert!(t2 >= t1);
        assert!(clock.unix() > 1_700_000_000);
    }

    #[test]
    fn system_rng_fills_buffers_non_trivially() {
        let rng = SystemRng;
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut a);
        rng.fill_bytes(&mut b);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn fast_rng_handles_arbitrary_lengths_including_unaligned() {
        let rng = FastRng;
        let mut empty = [];
        rng.fill_bytes(&mut empty);

        let mut small = [0u8; 3];
        let mut large = [0u8; 29];
        rng.fill_bytes(&mut small);
        rng.fill_bytes(&mut large);
        assert_ne!(large, [0u8; 29]);
    }
}
