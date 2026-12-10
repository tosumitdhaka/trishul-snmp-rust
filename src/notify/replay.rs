//! V3ReplayGuard, salt LRU, shared drop taxonomy, verdicts (← notify/v3.py:90–285)
//!
//! The RFC 3414 §3.2.7 receive-side replay and time-window checks live here,
//! together with the nine-member drop taxonomy shared by both notification
//! listeners (`DropReason`) and the verdict→reason mapping.

use crate::util::MutexExt;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use crate::time::Clock;

/// Receive-side time-window half-width in seconds (notify/v3.py:71).
const TIME_WINDOW_SECONDS: f64 = 150.0;
const MAX_ENGINE_BOOTS: i64 = 2_147_483_647;
/// Bounded per-(engine, username) salt cache size (notify/v3.py:72).
const SALT_CACHE_SIZE: usize = 64;
/// Maximum number of distinct engine IDs a guard tracks (LRU; §8 bounded
/// engine tracking). The reference keeps unbounded per-engine dicts
/// (notify/v3.py:203–204); only noAuthNoPriv traffic reaches the guard (auth
/// verification precedes it), so rotating engine IDs could otherwise grow the
/// maps without bound.
const DEFAULT_ENGINE_CAP: usize = 1024;

macro_rules! define_drop_reasons {
    ($($(#[$meta:meta])* $variant:ident = $idx:expr => $label:literal),* $(,)?) => {
        /// Shared drop taxonomy for the v2c and v3 notification listeners
        /// (notify/v3.py:90–107).
        ///
        /// One member per reason a received datagram is discarded instead of being
        /// surfaced as a notification event. The replay/time-window members map
        /// one-to-one onto [`V3ReceiveVerdict`]; the remaining members cover the v2c
        /// and v3 decode paths. The discriminant order doubles as the
        /// `crate::notify::listener::DropCounts` index order.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(usize)]
        pub enum DropReason {
            $($(#[$meta])* $variant = $idx,)*
        }

        impl DropReason {
            /// Total number of defined drop reasons.
            pub(crate) const COUNT: usize = [$(Self::$variant,)*].len();

            /// All defined drop reasons in discriminant order.
            pub(crate) const ALL: [Self; Self::COUNT] = [$(Self::$variant,)*];

            /// The wire/log label (the reference's `reason.value`).
            #[inline]
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)*
                }
            }
        }

        impl std::fmt::Display for DropReason {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

define_drop_reasons! {
    /// The datagram is not decodable BER for its version's message envelope.
    UndecodableBer = 0 => "undecodable-ber",
    /// v2c: the community is not allow-listed.
    WrongCommunity = 1 => "wrong-community",
    /// v1/v2c: the version INTEGER names an unsupported version.
    UnsupportedVersion = 2 => "unsupported-version",
    /// v3: the message names a user other than the configured one.
    WrongUser = 3 => "wrong-user",
    /// The message decoded but its PDU is not a notification.
    NotNotification = 4 => "not-notification",
    /// v3: the HMAC did not verify.
    AuthenticationFailed = 5 => "authentication-failed",
    /// v3: engine boots went backwards (replay).
    EngineBootsReplay = 6 => "engine-boots-replay",
    /// v3: engine time outside the ±150 s window.
    OutsideTimeWindow = 7 => "outside-time-window",
    /// v3: an identical (boots, time, salt) tuple was seen before.
    DuplicateSalt = 8 => "duplicate-salt",
}

/// Receive-side disposition for an inbound SNMPv3 notification
/// (notify/v3.py:75–87).
///
/// `Accept` is the only pass verdict; every other member names the reason an
/// RFC 3414 §3.2.7 receive-side check rejected the datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V3ReceiveVerdict {
    /// Fresh message: pass.
    Accept,
    /// Engine boots went backwards for a known engine.
    EngineBootsReplay,
    /// Engine time outside the lag/lead acceptance window.
    OutsideTimeWindow,
    /// The exact (boots, time, salt) tuple was seen before.
    DuplicateSalt,
}

/// Maps a non-`Accept` verdict onto the shared drop taxonomy
/// (notify/v3.py:110–118).
#[must_use]
pub fn drop_reason_from_verdict(verdict: V3ReceiveVerdict) -> Option<DropReason> {
    match verdict {
        V3ReceiveVerdict::Accept => None,
        V3ReceiveVerdict::EngineBootsReplay => Some(DropReason::EngineBootsReplay),
        V3ReceiveVerdict::OutsideTimeWindow => Some(DropReason::OutsideTimeWindow),
        V3ReceiveVerdict::DuplicateSalt => Some(DropReason::DuplicateSalt),
    }
}

/// Snapshot of an authoritative engine's boots/time and its monotonic anchor
/// (notify/v3.py:145–152).
#[derive(Clone, Debug)]
struct EngineBaseline {
    engine_boots: i64,
    engine_time: i64,
    monotonic: Duration,
}

/// Bounded LRU of recently seen (engine_boots, engine_time, salt) tuples
/// (notify/v3.py:154–185).
///
/// Mirrors the RFC 3414 §3.2.7 privacy salt cache. Entries are keyed by the
/// full (boots, time, salt) tuple so a salt may be legitimately reused once
/// either boots or time advances.
#[derive(Clone, PartialEq, Eq, Hash)]
enum SaltKey {
    Inline([u8; 8]),
    Heap(Vec<u8>),
}

impl SaltKey {
    #[inline]
    fn from_slice(salt: &[u8]) -> Self {
        if let Ok(arr) = <[u8; 8]>::try_from(salt) {
            Self::Inline(arr)
        } else {
            Self::Heap(salt.to_vec())
        }
    }
}

#[derive(Default)]
struct SaltCache {
    entries: HashMap<(i64, i64, SaltKey), ()>,
    order: VecDeque<(i64, i64, SaltKey)>,
    capacity: usize,
}

impl SaltCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    /// Records `salt` unless already seen for the same boots/time.
    fn check_and_record(&mut self, engine_boots: i64, engine_time: i64, salt: &[u8]) -> bool {
        let key = (engine_boots, engine_time, SaltKey::from_slice(salt));
        if self.entries.contains_key(&key) {
            if let Some(position) = self.order.iter().position(|candidate| *candidate == key)
                && let Some(recent) = self.order.remove(position)
            {
                self.order.push_back(recent);
            }
            return false;
        }
        self.entries.insert(key.clone(), ());
        self.order.push_back(key);
        if self.order.len() > self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        true
    }

    /// Drops all recorded salts (called when the engine reboots).
    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

/// One entry in the engine recency order: the engine id plus the generation it
/// was pushed with. An entry is a live recency record while its generation
/// matches `ReplayState::engine_generations`; after the engine is touched (or
/// re-adopted) a newer entry supersedes it and the old one is a dead tombstone,
/// skipped during eviction and swept by compaction.
#[derive(Debug)]
struct EngineOrderEntry {
    engine_id: Arc<[u8]>,
    generation: u64,
}

/// Per-engine and per-(engine, username) guard state behind the interior mutex.
#[derive(Default)]
struct ReplayState {
    baselines: HashMap<Arc<[u8]>, EngineBaseline>,
    salt_caches: HashMap<(Arc<[u8]>, String), SaltCache>,
    /// Live generation per engine — doubles as the live-engine set, which is
    /// always bounded by `engine_cap` (§8 bounded engine tracking).
    engine_generations: HashMap<Arc<[u8]>, u64>,
    /// Least-recently-used engine order (back = most recent) with lazy
    /// tombstones: touching an engine pushes a fresh entry and leaves the old
    /// one dead instead of splicing the deque (amortized O(1) — the O(cap)
    /// scan + `VecDeque::remove` of the pre-hardening implementation would run
    /// under the guard mutex on every datagram). The front-most *live* entry
    /// is evicted at the cap; dead entries are swept by
    /// [`V3ReplayGuard::compact_engine_order`] once they exceed the live
    /// bound.
    engine_order: VecDeque<EngineOrderEntry>,
    /// Monotonic generation counter, incremented on every push and never
    /// reused, so a re-adopted engine can never collide with its old
    /// tombstones.
    next_generation: u64,
}

/// RFC 3414 §3.2.7 receive-side replay and time-window checks
/// (notify/v3.py:188–285).
///
/// Tracks the authoritative engine (boots, time) baseline per engine_id,
/// anchored to the injected monotonic clock, plus a bounded per-(engine_id,
/// username) salt cache. Notifications that fail a check are dropped by the
/// caller; the returned [`V3ReceiveVerdict`] carries the reason.
///
/// The number of tracked engines is bounded by `engine_cap` (default 1024,
/// LRU): a new engine evicts the least-recently-used one at the cap, which
/// reverts to first-seen adoption on its next datagram — identical to a
/// brand-new engine (§8 bounded engine tracking). Recency tracking is
/// amortized O(1) per datagram: touched engines push a fresh recency entry and
/// leave the superseded one as a dead tombstone, swept by compaction once the
/// dead entries exceed the live bound (see [`V3ReplayGuard::with_engine_limit`]
/// for the test seam that pins the compaction invariant).
///
/// The salt-cache bound is per (engine, username): each tracked engine carries
/// one `SaltCache` (capacity `salt_cache_size`, default 64) *per username*.
/// A single-user listener therefore holds at most
/// `engine_cap × 1 × salt_cache_size` salt tuples; a multi-user listener would
/// grow one cache per username per engine, so the engine LRU bounds the total
/// to `engine_cap × users × salt_cache_size`. Only noAuthNoPriv traffic
/// reaches the guard (auth verification precedes it), so every salt is empty
/// in practice and the salt path is skipped (`check`) — the per-(engine, user)
/// bound is defensive.
///
/// The reference's `clock` callable is the `Clock` seam (§7) — a deterministic
/// test clock advances replay windows in the unit tests below.
pub struct V3ReplayGuard {
    state: std::sync::Mutex<ReplayState>,
    time_window_secs: u64,
    salt_cache_size: usize,
    engine_cap: usize,
    clock: Arc<dyn Clock>,
}

impl V3ReplayGuard {
    /// Creates a guard with the reference defaults (150 s window, 64-salt LRU,
    /// 1024 tracked engines).
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_limits(clock, TIME_WINDOW_SECONDS, SALT_CACHE_SIZE)
    }

    /// Creates a guard with explicit window and cache limits (test seam).
    #[must_use]
    pub fn with_limits(clock: Arc<dyn Clock>, time_window: f64, salt_cache_size: usize) -> Self {
        Self::with_engine_limit(clock, time_window, salt_cache_size, DEFAULT_ENGINE_CAP)
    }

    /// Creates a guard with explicit window, cache, and engine-tracking limits
    /// (test seam).
    ///
    /// An `engine_cap` of 0 degenerates to **first-seen-only adoption**: every
    /// datagram's engine is adopted and immediately evicted, so the replay and
    /// time-window checks never have a baseline to compare against and every
    /// datagram is accepted (the duplicate-salt cache is likewise reset on
    /// every adoption). This is a test-only seam — the public constructors
    /// [`V3ReplayGuard::new`] and [`V3ReplayGuard::with_limits`] always use the
    /// default 1024-engine cap, so the degenerate form is unreachable outside
    /// tests.
    #[must_use]
    pub fn with_engine_limit(
        clock: Arc<dyn Clock>,
        time_window: f64,
        salt_cache_size: usize,
        engine_cap: usize,
    ) -> Self {
        let time_window_secs = if time_window.is_finite() && time_window >= 0.0 {
            time_window as u64
        } else {
            0
        };
        Self {
            state: std::sync::Mutex::new(ReplayState::default()),
            time_window_secs,
            salt_cache_size,
            engine_cap,
            clock,
        }
    }

    /// Returns `Accept` for a fresh message, otherwise the drop reason
    /// (notify/v3.py:212–237).
    #[must_use]
    pub fn check(
        &self,
        engine_id: &[u8],
        engine_boots: i64,
        engine_time: i64,
        username: &str,
        salt: &[u8],
    ) -> V3ReceiveVerdict {
        self.check_with_auth(engine_id, engine_boots, engine_time, username, salt, false)
    }

    #[must_use]
    pub(crate) fn check_with_auth(
        &self,
        engine_id: &[u8],
        engine_boots: i64,
        engine_time: i64,
        username: &str,
        salt: &[u8],
        authenticated: bool,
    ) -> V3ReceiveVerdict {
        if !(0..MAX_ENGINE_BOOTS).contains(&engine_boots) {
            return V3ReceiveVerdict::EngineBootsReplay;
        }
        if !(0..=MAX_ENGINE_BOOTS).contains(&engine_time) {
            return V3ReceiveVerdict::OutsideTimeWindow;
        }
        let mut state = self.state.lock_unpoisoned();
        self.touch_engine(&mut state, engine_id);
        let verdict =
            self.check_boots_and_time(&mut state, engine_id, engine_boots, engine_time, false);
        if verdict != V3ReceiveVerdict::Accept {
            return verdict;
        }
        if !salt.is_empty()
            && !self.check_salt(
                &mut state,
                engine_id,
                username,
                engine_boots,
                engine_time,
                salt,
            )
        {
            return V3ReceiveVerdict::DuplicateSalt;
        }
        if authenticated {
            let _ =
                self.check_boots_and_time(&mut state, engine_id, engine_boots, engine_time, true);
        }
        V3ReceiveVerdict::Accept
    }

    /// Marks `engine_id` as most-recently-used; a tracked engine is never
    /// evicted while it keeps sending datagrams. O(1): the old recency entry
    /// is left as a dead tombstone (swept by [`Self::compact_engine_order`]).
    fn touch_engine(&self, state: &mut ReplayState, engine_id: &[u8]) {
        if let Some((existing_key, _)) = state.engine_generations.get_key_value(engine_id) {
            let key = Arc::clone(existing_key);
            self.push_engine_order(state, key);
        }
        self.compact_engine_order(state);
    }

    /// Pushes a fresh recency entry for a live engine and records its new
    /// generation (the superseded entry becomes a tombstone).
    fn push_engine_order(&self, state: &mut ReplayState, engine_id: Arc<[u8]>) {
        let generation = state.next_generation;
        state.next_generation += 1;
        state
            .engine_generations
            .insert(Arc::clone(&engine_id), generation);
        state.engine_order.push_back(EngineOrderEntry {
            engine_id,
            generation,
        });
    }

    /// Sweeps dead tombstones once they exceed the live bound: dead entries
    /// are `order.len() - live` (live ≤ `engine_cap`), so when dead ≥ cap the
    /// order is compacted back to exactly the live set. Amortized O(1) — at
    /// least `cap` pushes happen between compactions, and each sweep costs
    /// O(len) ≤ O(2·cap).
    fn compact_engine_order(&self, state: &mut ReplayState) {
        if self.engine_cap > 0
            && state
                .engine_order
                .len()
                .saturating_sub(state.engine_generations.len())
                >= self.engine_cap
        {
            state.engine_order.retain(|entry| {
                state.engine_generations.get(&entry.engine_id) == Some(&entry.generation)
            });
        }
    }

    /// Adopts a first-seen engine's baseline, recording LRU recency and
    /// evicting the least-recently-used engine at the cap. The evicted engine
    /// is removed from both maps, so its next datagram is adopted as
    /// first-seen (§8 bounded engine tracking).
    fn adopt_engine(&self, state: &mut ReplayState, engine_id: &[u8], baseline: EngineBaseline) {
        let key: Arc<[u8]> = Arc::from(engine_id);
        state.baselines.insert(Arc::clone(&key), baseline);
        self.push_engine_order(state, key);
        // The live set is now at cap + 1: evict the front-most *live* entry,
        // skipping dead tombstones (the front-most live entry is the LRU
        // engine). Adopting at most one engine per datagram means exactly one
        // live eviction restores the cap.
        while state.engine_generations.len() > self.engine_cap {
            let Some(oldest) = state.engine_order.pop_front() else {
                break;
            };
            if state.engine_generations.get(&oldest.engine_id) == Some(&oldest.generation) {
                state.engine_generations.remove(&oldest.engine_id);
                state.baselines.remove(&oldest.engine_id);
                state
                    .salt_caches
                    .retain(|(cached_engine_id, _), _| cached_engine_id != &oldest.engine_id);
                break;
            }
        }
        self.compact_engine_order(state);
    }

    fn check_boots_and_time(
        &self,
        state: &mut ReplayState,
        engine_id: &[u8],
        engine_boots: i64,
        engine_time: i64,
        latch_forward: bool,
    ) -> V3ReceiveVerdict {
        let now = self.clock.monotonic();
        let Some(baseline) = state.baselines.get(engine_id).cloned() else {
            self.adopt_engine(
                state,
                engine_id,
                EngineBaseline {
                    engine_boots,
                    engine_time,
                    monotonic: now,
                },
            );
            return V3ReceiveVerdict::Accept;
        };
        if engine_boots < baseline.engine_boots {
            return V3ReceiveVerdict::EngineBootsReplay;
        }
        if engine_boots == baseline.engine_boots {
            let elapsed = now.saturating_sub(baseline.monotonic).as_secs();
            let expected_time = (baseline.engine_time as u64).saturating_add(elapsed);
            if (engine_time as u64).abs_diff(expected_time) > self.time_window_secs {
                return V3ReceiveVerdict::OutsideTimeWindow;
            }
            if latch_forward
                && (engine_time as u64) > expected_time
                && let Some(slot) = state.baselines.get_mut(engine_id)
            {
                *slot = EngineBaseline {
                    engine_boots,
                    engine_time,
                    monotonic: now,
                };
            }
            return V3ReceiveVerdict::Accept;
        }
        // Engine rebooted: accept and rebase the baseline (and the salt cache).
        if let Some(slot) = state.baselines.get_mut(engine_id) {
            *slot = EngineBaseline {
                engine_boots,
                engine_time,
                monotonic: now,
            };
        } else {
            state.baselines.insert(
                Arc::from(engine_id),
                EngineBaseline {
                    engine_boots,
                    engine_time,
                    monotonic: now,
                },
            );
        }
        self.reset_salt_caches(state, engine_id);
        V3ReceiveVerdict::Accept
    }

    fn check_salt(
        &self,
        state: &mut ReplayState,
        engine_id: &[u8],
        username: &str,
        engine_boots: i64,
        engine_time: i64,
        salt: &[u8],
    ) -> bool {
        let engine_arc = state
            .baselines
            .get_key_value(engine_id)
            .map(|(k, _)| Arc::clone(k))
            .unwrap_or_else(|| Arc::from(engine_id));
        let key = (engine_arc, username.to_string());
        let cache = state
            .salt_caches
            .entry(key)
            .or_insert_with(|| SaltCache::new(self.salt_cache_size));
        cache.check_and_record(engine_boots, engine_time, salt)
    }

    fn reset_salt_caches(&self, state: &mut ReplayState, engine_id: &[u8]) {
        for (cached_engine_id, cache) in &mut state.salt_caches {
            if cached_engine_id.0.as_ref() == engine_id {
                cache.clear();
            }
        }
    }
}

#[cfg(test)]
#[path = "replay_tests.rs"]
mod tests;
