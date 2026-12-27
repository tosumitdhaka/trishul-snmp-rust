use super::*;
use crate::time::Clock;
use std::time::Duration;

const ENGINE_ID: &[u8] = b"\x80\x00\x01\x02\x03DDDDDDDDDDDD";
const ENGINE_A: &[u8] = b"\x80\x00\x00\x00\x00AAAAAAAA";
const ENGINE_B: &[u8] = b"\x80\x00\x00\x00\x00BBBBBBBB";
const ENGINE_C: &[u8] = b"\x80\x00\x00\x00\x00CCCCCCCC";
const USER: &str = "listener";
const SALT_A: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
const SALT_B: &[u8] = &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
const SALT_C: &[u8] = &[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];

/// Deterministic clock; `monotonic()` returns the frozen reading.
struct FakeClock {
    now: std::sync::Mutex<Duration>,
}

impl FakeClock {
    fn new() -> Self {
        Self {
            now: std::sync::Mutex::new(Duration::from_secs(1000)),
        }
    }

    fn advance(&self, seconds: f64) {
        *self.now.lock().unwrap() += Duration::from_secs_f64(seconds);
    }
}

impl Clock for FakeClock {
    fn monotonic(&self) -> Duration {
        *self.now.lock().unwrap()
    }

    fn unix(&self) -> u64 {
        0
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(FakeClock::new())
}

fn check(guard: &V3ReplayGuard, boots: i64, time: i64, salt: &[u8]) -> V3ReceiveVerdict {
    guard.check(ENGINE_ID, boots, time, USER, salt)
}

#[test]
fn accepts_first_seen_engine() {
    let guard = V3ReplayGuard::new(clock());
    assert_eq!(check(&guard, 5, 100, b""), V3ReceiveVerdict::Accept);
}

#[test]
fn rejects_engine_boots_going_backwards() {
    let guard = V3ReplayGuard::new(clock());
    assert_eq!(check(&guard, 5, 100, b""), V3ReceiveVerdict::Accept);
    assert_eq!(
        check(&guard, 4, 200, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
}

#[test]
fn rejects_time_outside_window() {
    let fake = Arc::new(FakeClock::new());
    let guard = V3ReplayGuard::new(fake.clone());
    assert_eq!(check(&guard, 5, 100, b""), V3ReceiveVerdict::Accept);
    fake.advance(1.0);
    assert_eq!(
        check(&guard, 5, 1100, b""),
        V3ReceiveVerdict::OutsideTimeWindow
    );
}

#[test]
fn accepts_time_advancing_with_monotonic_clock() {
    let fake = Arc::new(FakeClock::new());
    let guard = V3ReplayGuard::new(fake.clone());
    assert_eq!(check(&guard, 5, 100, b""), V3ReceiveVerdict::Accept);
    fake.advance(1.0);
    assert_eq!(check(&guard, 5, 101, b""), V3ReceiveVerdict::Accept);
    assert_eq!(check(&guard, 5, 99, b""), V3ReceiveVerdict::Accept);
}

#[test]
fn accepts_higher_boots_as_reboot() {
    let fake = Arc::new(FakeClock::new());
    let guard = V3ReplayGuard::new(fake.clone());
    assert_eq!(check(&guard, 5, 100, b""), V3ReceiveVerdict::Accept);
    fake.advance(2.0);
    assert_eq!(check(&guard, 6, 200, b""), V3ReceiveVerdict::Accept);
    // Baseline is rebased to the reboot snapshot.
    fake.advance(1.0);
    assert_eq!(check(&guard, 6, 201, b""), V3ReceiveVerdict::Accept);
    assert_eq!(
        check(&guard, 5, 999, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
}

#[test]
fn rejects_duplicate_salt_for_same_boots_time() {
    let guard = V3ReplayGuard::new(clock());
    assert_eq!(check(&guard, 5, 100, SALT_A), V3ReceiveVerdict::Accept);
    assert_eq!(
        check(&guard, 5, 100, SALT_A),
        V3ReceiveVerdict::DuplicateSalt
    );
}

#[test]
fn accepts_distinct_salt_for_same_boots_time() {
    let guard = V3ReplayGuard::new(clock());
    assert_eq!(check(&guard, 5, 100, SALT_A), V3ReceiveVerdict::Accept);
    assert_eq!(check(&guard, 5, 100, SALT_B), V3ReceiveVerdict::Accept);
}

#[test]
fn accepts_same_salt_after_time_advances() {
    let fake = Arc::new(FakeClock::new());
    let guard = V3ReplayGuard::new(fake.clone());
    assert_eq!(check(&guard, 5, 100, SALT_A), V3ReceiveVerdict::Accept);
    fake.advance(1.0);
    assert_eq!(check(&guard, 5, 101, SALT_A), V3ReceiveVerdict::Accept);
}

#[test]
fn reboot_clears_salt_cache() {
    let guard = V3ReplayGuard::with_limits(clock(), 150.0, 2);
    assert_eq!(check(&guard, 5, 100, SALT_A), V3ReceiveVerdict::Accept);
    // A reboot may legitimately reuse a pre-reboot salt.
    assert_eq!(check(&guard, 6, 200, SALT_A), V3ReceiveVerdict::Accept);
    // ... and the post-reboot salt is now protected against replay.
    assert_eq!(
        check(&guard, 6, 200, SALT_A),
        V3ReceiveVerdict::DuplicateSalt
    );
}

#[test]
fn ignores_empty_salt_for_unencrypted_messages() {
    let guard = V3ReplayGuard::new(clock());
    assert_eq!(check(&guard, 5, 100, b""), V3ReceiveVerdict::Accept);
    // No privacy salt to fingerprint, so an identical unencrypted datagram
    // is only bounded by the boots/time window check.
    assert_eq!(check(&guard, 5, 100, b""), V3ReceiveVerdict::Accept);
}

#[test]
fn salt_cache_is_bounded() {
    let guard = V3ReplayGuard::with_limits(clock(), 150.0, 2);
    assert_eq!(check(&guard, 5, 100, SALT_A), V3ReceiveVerdict::Accept);
    assert_eq!(check(&guard, 5, 100, SALT_B), V3ReceiveVerdict::Accept);
    // Inserting a third salt evicts SALT_A, which is then indistinguishable
    // from a fresh salt.
    assert_eq!(check(&guard, 5, 100, SALT_C), V3ReceiveVerdict::Accept);
    assert_eq!(check(&guard, 5, 100, SALT_A), V3ReceiveVerdict::Accept);
}

#[test]
fn duplicate_salt_refreshes_recency() {
    // A duplicate still counts as a recent touch (v3.py:174–175
    // move_to_end): after A/B then a duplicate A, inserting C evicts B,
    // not A.
    let guard = V3ReplayGuard::with_limits(clock(), 150.0, 2);
    assert_eq!(check(&guard, 5, 100, SALT_A), V3ReceiveVerdict::Accept);
    assert_eq!(check(&guard, 5, 100, SALT_B), V3ReceiveVerdict::Accept);
    // Duplicate A refreshes its recency.
    assert_eq!(
        check(&guard, 5, 100, SALT_A),
        V3ReceiveVerdict::DuplicateSalt
    );
    // C evicts the least-recently-used entry: B.
    assert_eq!(check(&guard, 5, 100, SALT_C), V3ReceiveVerdict::Accept);
    assert_eq!(
        check(&guard, 5, 100, SALT_A),
        V3ReceiveVerdict::DuplicateSalt,
        "A survived the eviction"
    );
    assert_eq!(
        check(&guard, 5, 100, SALT_B),
        V3ReceiveVerdict::Accept,
        "B was evicted"
    );
}

#[test]
fn engine_tracking_is_bounded_at_cap() {
    // Inserting cap+1 engines retains exactly the cap: the oldest engine
    // is evicted and the two most recent keep their baselines.
    let guard = V3ReplayGuard::with_engine_limit(clock(), 150.0, 2, 2);
    assert_eq!(
        guard.check(ENGINE_A, 5, 100, USER, b""),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_B, 5, 100, USER, b""),
        V3ReceiveVerdict::Accept
    );
    // C evicts A (the LRU engine).
    assert_eq!(
        guard.check(ENGINE_C, 5, 100, USER, b""),
        V3ReceiveVerdict::Accept
    );
    // B and C are still tracked: going backwards is a replay.
    assert_eq!(
        guard.check(ENGINE_B, 4, 200, USER, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
    assert_eq!(
        guard.check(ENGINE_C, 4, 200, USER, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
    // A was evicted: its next datagram is adopted first-seen — a lower
    // boots value is accepted, exactly like a brand-new engine.
    assert_eq!(
        guard.check(ENGINE_A, 1, 10, USER, b""),
        V3ReceiveVerdict::Accept
    );
}

#[test]
fn access_refreshes_engine_recency() {
    let guard = V3ReplayGuard::with_engine_limit(clock(), 150.0, 2, 2);
    assert_eq!(
        guard.check(ENGINE_A, 5, 100, USER, b""),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_B, 5, 100, USER, b""),
        V3ReceiveVerdict::Accept
    );
    // Accessing A refreshes its recency; B is now the LRU engine.
    assert_eq!(
        guard.check(ENGINE_A, 5, 101, USER, b""),
        V3ReceiveVerdict::Accept
    );
    // Inserting C evicts B, not A.
    assert_eq!(
        guard.check(ENGINE_C, 5, 100, USER, b""),
        V3ReceiveVerdict::Accept
    );
    // A is still tracked: going backwards is a replay.
    assert_eq!(
        guard.check(ENGINE_A, 4, 200, USER, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
    // B was evicted and reverts to first-seen adoption.
    assert_eq!(
        guard.check(ENGINE_B, 1, 10, USER, b""),
        V3ReceiveVerdict::Accept
    );
}

#[test]
fn rejected_packets_do_not_refresh_engine_recency() {
    let fake = Arc::new(FakeClock::new());
    let guard = V3ReplayGuard::with_engine_limit(fake.clone(), 150.0, 2, 2);
    assert_eq!(
        guard.check(ENGINE_A, 5, 100, USER, SALT_A),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_B, 5, 100, USER, SALT_B),
        V3ReceiveVerdict::Accept
    );
    // Rejected packets for A (boots replay, outside window, duplicate salt)
    // must NOT refresh A's LRU position.
    assert_eq!(
        guard.check(ENGINE_A, 4, 200, USER, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
    assert_eq!(
        guard.check(ENGINE_A, 5, 1000, USER, b""),
        V3ReceiveVerdict::OutsideTimeWindow
    );
    assert_eq!(
        guard.check(ENGINE_A, 5, 100, USER, SALT_A),
        V3ReceiveVerdict::DuplicateSalt
    );
    // Inserting C must therefore evict A, leaving B tracked.
    assert_eq!(
        guard.check(ENGINE_C, 5, 100, USER, b""),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_B, 4, 200, USER, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
    assert_eq!(
        guard.check(ENGINE_A, 1, 10, USER, b""),
        V3ReceiveVerdict::Accept
    );
}

#[test]
fn engine_tracking_compacts_tombstones_within_the_cap_plus_tombstone_bound() {
    // The amortized-O(1) claim, pinned as a compaction invariant (the task
    // explicitly does NOT require a time-budget test): a large sequence of
    // distinct engines plus hot re-touches must never grow the live maps
    // past the cap, and the recency deque (live entries + lazy tombstones)
    // must never exceed cap + tombstone bound. Tombstones are swept once
    // they reach the cap, so every surviving order entry matches its
    // generation.
    const CAP: usize = 32;
    const ENGINES: usize = 4096;
    let guard = V3ReplayGuard::with_engine_limit(clock(), 150.0, 2, CAP);
    for i in 0..ENGINES {
        let mut engine = vec![0x80, 0x00, 0x00, 0x00, 0x00];
        engine.extend_from_slice(format!("{i:08}").as_bytes());
        assert_eq!(
            guard.check(&engine, 5, 100, USER, b""),
            V3ReceiveVerdict::Accept
        );
        // Hot re-touch: revisiting a tracked engine keeps it live and
        // accumulates tombstones (the pre-hardening O(cap) scan would
        // dominate this sequence).
        if i % 64 == 0 {
            let hot = b"\x80\x00\x00\x00\x00hot      ".to_vec();
            assert_eq!(
                guard.check(&hot, 5, 100, USER, b""),
                V3ReceiveVerdict::Accept
            );
        }
    }
    let state = guard.state.lock().unwrap();
    assert!(
        state.baselines.len() <= CAP,
        "live baselines bounded by the cap: {}",
        state.baselines.len()
    );
    assert!(
        state.engine_generations.len() <= CAP,
        "live generation map bounded by the cap: {}",
        state.engine_generations.len()
    );
    let dead = state.engine_order.len() - state.engine_generations.len();
    assert!(
        dead <= CAP,
        "tombstones swept once they reach the cap: {dead}"
    );
    assert!(
        state.engine_order.len() <= state.engine_generations.len() + CAP,
        "recency deque bounded by live count + tombstone bound (2×cap): {}",
        state.engine_order.len()
    );
}

#[test]
fn evicted_engine_reverts_to_first_seen_adoption() {
    // Cap of one: every new engine evicts the previous one. The evicted
    // engine's next datagram is adopted as a brand-new baseline — a lower
    // boots value does NOT trigger the replay check.
    let guard = V3ReplayGuard::with_engine_limit(clock(), 150.0, 2, 1);
    assert_eq!(
        guard.check(ENGINE_A, 9, 900, USER, b""),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_B, 9, 900, USER, b""),
        V3ReceiveVerdict::Accept,
        "B evicts A"
    );
    assert_eq!(
        guard.check(ENGINE_A, 1, 10, USER, b""),
        V3ReceiveVerdict::Accept,
        "evicted A is adopted first-seen"
    );
    // The re-adopted baseline now guards A normally.
    assert_eq!(
        guard.check(ENGINE_A, 0, 10, USER, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
}

#[test]
fn engine_cap_does_not_affect_verdicts_within_capacity() {
    // The cap bounds tracked-engine COUNT, not per-engine semantics:
    // within the cap every check behaves exactly like the default guard
    // (boots replay, salt dedup, reboot rebase all unchanged).
    let fake = Arc::new(FakeClock::new());
    let guard = V3ReplayGuard::with_engine_limit(fake.clone(), 150.0, 2, 2);
    assert_eq!(
        guard.check(ENGINE_A, 5, 100, USER, SALT_A),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_B, 5, 100, USER, SALT_A),
        V3ReceiveVerdict::Accept
    );
    // Duplicate salt is still rejected for a tracked engine.
    assert_eq!(
        guard.check(ENGINE_A, 5, 100, USER, SALT_A),
        V3ReceiveVerdict::DuplicateSalt
    );
    // Boots going backwards is still a replay.
    assert_eq!(
        guard.check(ENGINE_A, 4, 200, USER, b""),
        V3ReceiveVerdict::EngineBootsReplay
    );
    // A reboot still rebases the baseline (and the salt cache).
    assert_eq!(
        guard.check(ENGINE_B, 6, 200, USER, SALT_A),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_B, 6, 200, USER, SALT_A),
        V3ReceiveVerdict::DuplicateSalt
    );
}

#[test]
fn engine_cap_zero_degrades_to_first_seen_only_adoption() {
    // Pins the documented `with_engine_limit(.., 0)` seam (test-only;
    // unreachable publicly): every datagram's engine is adopted and
    // immediately evicted, so no baseline or salt state survives — a lower
    // boots value and a repeated salt are both accepted, exactly like a
    // brand-new engine every time.
    let guard = V3ReplayGuard::with_engine_limit(clock(), 150.0, 2, 0);
    assert_eq!(
        guard.check(ENGINE_A, 9, 900, USER, b""),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_A, 1, 10, USER, b""),
        V3ReceiveVerdict::Accept,
        "no baseline survives cap 0"
    );
    assert_eq!(
        guard.check(ENGINE_A, 0, 10, USER, b""),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_A, 5, 100, USER, SALT_A),
        V3ReceiveVerdict::Accept
    );
    assert_eq!(
        guard.check(ENGINE_A, 5, 100, USER, SALT_A),
        V3ReceiveVerdict::Accept,
        "no salt-cache state survives cap 0"
    );
}

#[test]
fn verdict_reason_labels_match_reference() {
    assert_eq!(drop_reason_from_verdict(V3ReceiveVerdict::Accept), None);
    assert_eq!(
        drop_reason_from_verdict(V3ReceiveVerdict::EngineBootsReplay)
            .unwrap()
            .as_str(),
        "engine-boots-replay"
    );
    assert_eq!(
        drop_reason_from_verdict(V3ReceiveVerdict::OutsideTimeWindow)
            .unwrap()
            .as_str(),
        "outside-time-window"
    );
    assert_eq!(
        drop_reason_from_verdict(V3ReceiveVerdict::DuplicateSalt)
            .unwrap()
            .as_str(),
        "duplicate-salt"
    );
    for (reason, label) in [
        (DropReason::UndecodableBer, "undecodable-ber"),
        (DropReason::WrongCommunity, "wrong-community"),
        (DropReason::UnsupportedVersion, "unsupported-version"),
        (DropReason::WrongUser, "wrong-user"),
        (DropReason::NotNotification, "not-notification"),
        (DropReason::AuthenticationFailed, "authentication-failed"),
    ] {
        assert_eq!(reason.as_str(), label);
    }
}
