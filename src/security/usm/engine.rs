//! Peer/local engine state, compiled keys, and shared Ku cache

use crate::util::RwLockExt;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::security::usm::auth::CompiledAuthKey;
use crate::security::usm::kdf::{AuthProtocol, password_to_ku};
use crate::security::usm::privacy::CompiledPrivCipher;

/// Clamp an advanced engineTime to the signed BER INTEGER maximum:
/// RFC 3414 defines engineTime as a 32-bit
/// counter, but the wire INTEGER is signed.
const MAX_ENGINE_TIME: u32 = (1 << 31) - 1;

/// Bounded-LRU capacity for localized-key derivations.
const KEY_CACHE_CAPACITY: usize = 64;
/// Default maximum capacity for [`EngineCache`].
const DEFAULT_ENGINE_CACHE_CAPACITY: usize = 4096;
/// Default maximum capacity for [`UsmKeyCache`].
const DEFAULT_USM_KEY_CACHE_CAPACITY: usize = 256;

/// Cached authoritative peer engine state for a `(host, port)` target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedEngineState {
    /// Authoritative peer `snmpEngineID`.
    pub engine_id: Vec<u8>,
    /// Authoritative `snmpEngineBoots` at capture time.
    pub engine_boots: u32,
    /// Authoritative `snmpEngineTime` at capture time.
    pub engine_time: u32,
    /// Monotonic timestamp when this entry was captured.
    pub monotonic_ref: Duration,
}

trait EngineKeyRef {
    fn host(&self) -> &str;
    fn port(&self) -> u16;
}

impl PartialEq for dyn EngineKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.port() == other.port() && self.host() == other.host()
    }
}

impl Eq for dyn EngineKeyRef + '_ {}

impl std::hash::Hash for dyn EngineKeyRef + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.host().hash(state);
        self.port().hash(state);
    }
}

#[derive(Clone, Debug)]
struct EngineKey(String, u16);

impl EngineKeyRef for EngineKey {
    fn host(&self) -> &str {
        &self.0
    }
    fn port(&self) -> u16 {
        self.1
    }
}

impl PartialEq for EngineKey {
    fn eq(&self, other: &Self) -> bool {
        self.1 == other.1 && self.0 == other.0
    }
}

impl Eq for EngineKey {}

impl std::hash::Hash for EngineKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
        self.1.hash(state);
    }
}

impl<'a> std::borrow::Borrow<dyn EngineKeyRef + 'a> for EngineKey {
    fn borrow(&self) -> &(dyn EngineKeyRef + 'a) {
        self
    }
}

struct EngineKeyLookup<'a>(&'a str, u16);

impl EngineKeyRef for EngineKeyLookup<'_> {
    fn host(&self) -> &str {
        self.0
    }
    fn port(&self) -> u16 {
        self.1
    }
}

#[derive(Debug)]
struct EngineCacheInner {
    entries: HashMap<EngineKey, CachedEngineState>,
    order: VecDeque<EngineKey>,
    capacity: usize,
}

impl EngineCacheInner {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }
}

/// Thread-safe cache of discovered SNMPv3 peer engine states keyed by `(host, port)`.
///
/// Sharing an `Arc<EngineCache>` across sessions targeting the same agents
/// avoids repeating the RFC 3414 discovery round-trip on reconnect while
/// continuing to advance `engineTime` monotonically and updating entries on
/// `usmStatsNotInTimeWindows` recovery or explicit rediscovery.
#[derive(Clone, Debug)]
pub struct EngineCache {
    inner: Arc<RwLock<EngineCacheInner>>,
}

impl Default for EngineCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_ENGINE_CACHE_CAPACITY)
    }
}

impl EngineCache {
    /// Creates an empty engine cache with the default capacity (4096 entries).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty engine cache bounded to `capacity` entries (clamped to >= 1).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(EngineCacheInner::new(capacity))),
        }
    }

    /// Looks up a cached peer engine entry for `(host, port)` in O(1) time.
    #[must_use]
    pub fn get(&self, host: &str, port: u16) -> Option<CachedEngineState> {
        let lookup = EngineKeyLookup(host, port);
        let key: &dyn EngineKeyRef = &lookup;
        self.inner.read_unpoisoned().entries.get(key).cloned()
    }

    /// Inserts or replaces the cached peer engine entry for `(host, port)`,
    /// evicting the oldest entry if the cache is at capacity.
    pub fn insert(&self, host: impl Into<String>, port: u16, state: CachedEngineState) {
        let key = EngineKey(host.into(), port);
        let mut guard = self.inner.write_unpoisoned();
        if let Some(existing) = guard.entries.get_mut(&key) {
            *existing = state;
            return;
        }
        while guard.entries.len() >= guard.capacity {
            if let Some(oldest) = guard.order.pop_front() {
                guard.entries.remove(&oldest);
            } else {
                break;
            }
        }
        guard.order.push_back(key.clone());
        guard.entries.insert(key, state);
    }

    /// Removes the cached entry for `(host, port)` in O(1) time, returning it if present.
    pub fn remove(&self, host: &str, port: u16) -> Option<CachedEngineState> {
        let lookup = EngineKeyLookup(host, port);
        let key: &dyn EngineKeyRef = &lookup;
        let mut guard = self.inner.write_unpoisoned();
        let removed = guard.entries.remove(key)?;
        if let Some(pos) = guard
            .order
            .iter()
            .position(|k| k.1 == port && k.0.as_str() == host)
        {
            guard.order.remove(pos);
        }
        Some(removed)
    }

    /// Clears all cached peer engine entries.
    pub fn clear(&self) {
        let mut guard = self.inner.write_unpoisoned();
        guard.entries.clear();
        guard.order.clear();
    }

    /// Returns the number of cached peer engine entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read_unpoisoned().entries.len()
    }

    /// Returns `true` if no peer engine entries are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.read_unpoisoned().entries.is_empty()
    }
}

/// Explicit sender-authoritative engine state for outbound SNMPv3 traps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsmLocalEngine {
    /// Authoritative engine identifier.
    pub engine_id: Vec<u8>,
    /// Authoritative engine boots counter.
    pub engine_boots: u32,
    /// Engine time at the moment the state is supplied; senders advance it
    /// with a monotonic clock.
    pub engine_time: u32,
}

/// Length-prefixed key-material wrapper usable as a HashMap key. The prefix
/// removes the ambiguity of variable-length engineID‖passphrase concatenations
/// (review NIT 11) and the payload is `Zeroizing` on drop.
#[derive(Clone)]
pub(crate) struct KeyMaterial(Zeroizing<Vec<u8>>);

impl KeyMaterial {
    /// Builds the key from length-prefixed parts (`[len][part]…`).
    pub(crate) fn new(parts: &[&[u8]]) -> Self {
        let cap: usize = parts.iter().map(|p| 4 + p.len()).sum();
        let mut key = Vec::with_capacity(cap);
        for part in parts {
            key.extend_from_slice(&(part.len() as u32).to_be_bytes());
            key.extend_from_slice(part);
        }
        Self(Zeroizing::new(key))
    }
}

impl PartialEq for KeyMaterial {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}
impl Eq for KeyMaterial {}
impl std::hash::Hash for KeyMaterial {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.as_slice().hash(state);
    }
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyMaterial(<redacted>)")
    }
}

// The map owns zeroizing material; a lookup only borrows the caller's bytes.
// Both forms hash and compare the same typed (protocol, byte slice) pair.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct KuLookup<'a>(AuthProtocol, &'a [u8]);

trait KuKeyRef {
    fn as_lookup(&self) -> KuLookup<'_>;
}

impl KuKeyRef for KuLookup<'_> {
    fn as_lookup(&self) -> KuLookup<'_> {
        *self
    }
}

#[derive(Clone)]
struct KuCacheKey {
    protocol: AuthProtocol,
    material: KeyMaterial,
}

impl KuCacheKey {
    fn new(protocol: AuthProtocol, passphrase: &[u8]) -> Self {
        Self {
            protocol,
            material: KeyMaterial::new(&[passphrase]),
        }
    }
}

impl KuKeyRef for KuCacheKey {
    fn as_lookup(&self) -> KuLookup<'_> {
        // This key is constructed from exactly one length-prefixed part.
        KuLookup(self.protocol, &self.material.0[4..])
    }
}

impl PartialEq for dyn KuKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_lookup() == other.as_lookup()
    }
}

impl Eq for dyn KuKeyRef + '_ {}

impl std::hash::Hash for dyn KuKeyRef + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_lookup().hash(state);
    }
}

impl PartialEq for KuCacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_lookup() == other.as_lookup()
    }
}

impl Eq for KuCacheKey {}

impl std::hash::Hash for KuCacheKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_lookup().hash(state);
    }
}

impl<'a> std::borrow::Borrow<dyn KuKeyRef + 'a> for KuCacheKey {
    fn borrow(&self) -> &(dyn KuKeyRef + 'a) {
        self
    }
}

struct KuCacheInner {
    entries: HashMap<KuCacheKey, Zeroizing<Vec<u8>>>,
    order: VecDeque<KuCacheKey>,
    capacity: usize,
}

impl KuCacheInner {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }
}

/// Shared fleet-wide cache of engine-independent user keys (`Ku`), avoiding
/// repeated 1 MiB RFC 3414 KDF computations across sessions sharing passphrases.
#[derive(Clone)]
pub struct UsmKeyCache {
    inner: Arc<RwLock<KuCacheInner>>,
}

impl Default for UsmKeyCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_USM_KEY_CACHE_CAPACITY)
    }
}

impl std::fmt::Debug for UsmKeyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UsmKeyCache(<redacted>)")
    }
}

impl UsmKeyCache {
    /// Creates an empty shared Ku cache with the default capacity (256 entries).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty shared Ku cache bounded to `capacity` entries (clamped to >= 1).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(KuCacheInner::new(capacity))),
        }
    }

    /// Clears all cached passphrases and derived `Ku` keys (zeroized on drop).
    pub fn clear(&self) {
        let mut guard = self.inner.write_unpoisoned();
        guard.entries.clear();
        guard.order.clear();
    }

    /// Returns the number of cached `Ku` entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read_unpoisoned().entries.len()
    }

    /// Returns `true` if no `Ku` entries are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.read_unpoisoned().entries.is_empty()
    }

    /// Returns `(ku, derived_now)` for `(protocol, passphrase)`.
    pub(crate) fn get_or_derive(
        &self,
        protocol: AuthProtocol,
        passphrase: &[u8],
    ) -> (Zeroizing<Vec<u8>>, bool) {
        let lookup = KuLookup(protocol, passphrase);
        let query: &dyn KuKeyRef = &lookup;
        {
            let guard = self.inner.read_unpoisoned();
            if let Some(ku) = guard.entries.get(query) {
                return (ku.clone(), false);
            }
        }
        let ku = password_to_ku(passphrase, protocol);
        let mut guard = self.inner.write_unpoisoned();
        if let Some(existing) = guard.entries.get(query) {
            return (existing.clone(), false);
        }
        while guard.entries.len() >= guard.capacity {
            if let Some(oldest) = guard.order.pop_front() {
                guard.entries.remove(&oldest);
            } else {
                break;
            }
        }
        let ku_key = KuCacheKey::new(protocol, passphrase);
        guard.order.push_back(ku_key.clone());
        guard.entries.insert(ku_key, ku.clone());
        (ku, true)
    }
}

/// Pre-compiled HMAC + cipher templates for an active `engine_id`, wrapped in
/// `Arc` so `wrap_pdu` and `unwrap_message` can snapshot them under the lock
/// and run all BER + crypto outside the mutex.
#[derive(Clone)]
pub(crate) struct CompiledUsmKeys {
    pub(crate) engine_id: Vec<u8>,
    pub(crate) auth: CompiledAuthKey,
    pub(crate) priv_cipher: Option<CompiledPrivCipher>,
}

/// Bounded LRU of derived keys keyed by [`KeyMaterial`].
#[derive(Clone)]
pub(crate) struct KeyCache {
    entries: HashMap<KeyMaterial, Zeroizing<Vec<u8>>>,
    order: VecDeque<KeyMaterial>,
    capacity: usize,
}

impl Default for KeyCache {
    fn default() -> Self {
        Self::new(KEY_CACHE_CAPACITY)
    }
}

impl KeyCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    /// Looks up a key, touching recency.
    pub(crate) fn get(&mut self, key: &KeyMaterial) -> Option<Zeroizing<Vec<u8>>> {
        if !self.entries.contains_key(key) {
            return None;
        }
        if let Some(position) = self.order.iter().position(|k| k == key)
            && let Some(recent) = self.order.remove(position)
        {
            self.order.push_back(recent);
        }
        self.entries.get(key).cloned()
    }

    pub(crate) fn set(&mut self, key: KeyMaterial, value: Zeroizing<Vec<u8>>) {
        if !self.entries.contains_key(&key) {
            self.order.push_back(key.clone());
            if self.order.len() > self.capacity
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, value);
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Peer engine state and per-model bookkeeping, all behind the model's
/// `std::sync::Mutex` (§5.4 — no guard is ever held across an await).
#[derive(Clone, Default)]
pub(crate) struct UsmEngineState {
    /// Authoritative peer engine id (empty until discovery).
    pub(crate) peer_engine_id: Vec<u8>,
    /// Authoritative peer engine boots.
    pub(crate) peer_engine_boots: u32,
    /// Authoritative peer engine time at the monotonic anchor.
    pub(crate) peer_engine_time: u32,
    /// Monotonic anchor captured when authoritative state was adopted; lets
    /// `wrap_pdu` advance engineTime without a new discovery probe.
    pub(crate) monotonic_ref: Option<Duration>,
    /// Monotonic anchor for the local authoritative engine (traps).
    pub(crate) local_engine_anchor: Option<Duration>,
    /// The stashed recovery report awaiting `take_recovery`.
    pub(crate) recovery_report: Option<crate::error::EngineReport>,
    /// Per-`msg_id` recovery reports so concurrent SNMPv3 requests never
    /// overwrite each other's pending recovery state.
    pub(crate) recovery_by_msg_id: HashMap<u32, crate::error::EngineReport>,
    /// FIFO insertion order of keys in `recovery_by_msg_id` for bounded eviction.
    pub(crate) recovery_order: VecDeque<u32>,
    /// Per-(protocol, password) engine-independent Ku cache (or fleet-shared).
    pub(crate) ku_cache: UsmKeyCache,
    /// Bounded LRU of localized auth keys keyed by `engine_id || password`.
    pub(crate) localized_cache: KeyCache,
    /// Bounded LRU of localized privacy keys keyed by `protocol || engine_id || password`.
    pub(crate) priv_key_cache: KeyCache,
    /// Pre-compiled HMAC + cipher templates for the current active engine.
    pub(crate) active_keys: Option<Arc<CompiledUsmKeys>>,
    /// First octet of the last CBC (3DES) salt, for the first-octet change
    /// rule.
    pub(crate) last_cbc_salt_first_octet: Option<u8>,
    /// Message id counter.
    pub(crate) msg_id_counter: u32,
    /// Test-only: passphrase→Ku derivation count for this model (the
    /// reference's `_ku` monkeypatch surface; pins cross-datagram KDF reuse).
    #[cfg(test)]
    pub(crate) kdf_calls: u64,
}

impl UsmEngineState {
    /// Next monotonically increasing message id (wraps at u32).
    pub(crate) fn next_msg_id(&mut self) -> u32 {
        if self.msg_id_counter >= MAX_ENGINE_TIME {
            self.msg_id_counter = 1;
        } else {
            self.msg_id_counter += 1;
        }
        self.msg_id_counter
    }

    /// Record authoritative peer engine state and reset the time base.
    /// A changed engine id or a reboot
    /// (boots change) invalidates the localized-key caches.
    pub(crate) fn adopt_engine_state(
        &mut self,
        engine_id: Vec<u8>,
        engine_boots: u32,
        engine_time: u32,
        now: Duration,
    ) {
        if engine_id != self.peer_engine_id || engine_boots != self.peer_engine_boots {
            self.localized_cache.clear();
            self.priv_key_cache.clear();
            self.active_keys = None;
        }
        self.peer_engine_id = engine_id;
        self.peer_engine_boots = engine_boots;
        self.peer_engine_time = engine_time;
        self.monotonic_ref = Some(now);
    }

    /// Clears cached peer engine state and localized key caches so the next
    /// discovery probe starts from a clean slate.
    pub(crate) fn clear_peer_state(&mut self) {
        self.peer_engine_id.clear();
        self.peer_engine_boots = 0;
        self.peer_engine_time = 0;
        self.monotonic_ref = None;
        self.recovery_report = None;
        self.recovery_by_msg_id.clear();
        self.recovery_order.clear();
        self.localized_cache.clear();
        self.priv_key_cache.clear();
        self.active_keys = None;
    }

    /// Peer `(engine_boots, engine_time)` now, rolling `engine_time` modulo
    /// `2^31` and incrementing `engine_boots` per RFC 3414 §2.2.2 (latching at
    /// `MAX_ENGINE_TIME` when boots saturates).
    #[inline]
    pub(crate) fn current_engine_boots_and_time(&self, now: Duration) -> (u32, u32) {
        let base_time = u64::from(self.peer_engine_time.min(MAX_ENGINE_TIME));
        let elapsed = match self.monotonic_ref {
            Some(ref_then) => now.saturating_sub(ref_then).as_secs(),
            None => 0,
        };
        let total_time = base_time.saturating_add(elapsed);
        let modulus = u64::from(MAX_ENGINE_TIME) + 1;
        let boot_increments = total_time / modulus;
        let new_boots = u64::from(self.peer_engine_boots).saturating_add(boot_increments);
        if new_boots >= u64::from(MAX_ENGINE_TIME) {
            (MAX_ENGINE_TIME, MAX_ENGINE_TIME)
        } else {
            (new_boots as u32, (total_time % modulus) as u32)
        }
    }

    /// Peer engine time now: discovery value plus elapsed monotonic time.
    #[inline]
    #[cfg(test)]
    pub(crate) fn current_engine_time(&self, now: Duration) -> u32 {
        self.current_engine_boots_and_time(now).1
    }
}

/// Advances a local engine's time by the elapsed monotonic time since the
/// anchor, clamping to the signed-INTEGER max.
pub(crate) fn advance_local_engine(
    engine: &UsmLocalEngine,
    anchor: Option<Duration>,
    now: Duration,
) -> (UsmLocalEngine, Option<Duration>) {
    let anchor = match anchor {
        Some(a) => a,
        None => now,
    };
    let elapsed = now.saturating_sub(anchor).as_secs();
    let base_time = u64::from(engine.engine_time.min(MAX_ENGINE_TIME));
    let total_time = base_time.saturating_add(elapsed);
    let modulus = u64::from(MAX_ENGINE_TIME) + 1;
    let boot_increments = total_time / modulus;
    let new_boots = u64::from(engine.engine_boots).saturating_add(boot_increments);
    let (engine_boots, engine_time) = if new_boots >= u64::from(MAX_ENGINE_TIME) {
        (MAX_ENGINE_TIME, MAX_ENGINE_TIME)
    } else {
        (new_boots as u32, (total_time % modulus) as u32)
    };
    let advanced = UsmLocalEngine {
        engine_id: engine.engine_id.clone(),
        engine_boots,
        engine_time,
    };
    (advanced, Some(anchor))
}

#[cfg(test)]
mod ku_cache_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_cache_evicts_lru_at_capacity() {
        let mut cache = KeyCache::new(2);
        let a = KeyMaterial::new(&[b"a"]);
        let b = KeyMaterial::new(&[b"b"]);
        let c = KeyMaterial::new(&[b"c"]);
        cache.set(a.clone(), Zeroizing::new(vec![1]));
        cache.set(b.clone(), Zeroizing::new(vec![2]));
        // Touch "a" so it becomes most-recently-used.
        assert!(cache.get(&a).is_some());
        cache.set(c.clone(), Zeroizing::new(vec![3]));
        assert_eq!(cache.len(), 2);
        // "b" was least-recently-used when "c" arrived.
        assert!(cache.get(&a).is_some());
        assert!(cache.get(&b).is_none());
        assert!(cache.get(&c).is_some());
    }

    #[test]
    fn key_material_length_prefixes_parts() {
        // engine_id‖passphrase must not be ambiguous: "ab"+"c" vs "a"+"bc".
        let one = KeyMaterial::new(&[b"ab", b"c"]);
        let two = KeyMaterial::new(&[b"a", b"bc"]);
        assert_ne!(one, two);
    }

    #[test]
    fn engine_time_advances_from_anchor() {
        let mut state = UsmEngineState::default();
        state.adopt_engine_state(vec![1, 2], 9, 1000, Duration::from_secs(100));
        assert_eq!(state.current_engine_time(Duration::from_secs(150)), 1050);
        // A reboot (boots change) clears the localized cache.
        state
            .localized_cache
            .set(KeyMaterial::new(&[b"k"]), Zeroizing::new(vec![1]));
        state.adopt_engine_state(vec![1, 2], 10, 1, Duration::from_secs(200));
        assert_eq!(state.localized_cache.len(), 0);
    }

    #[test]
    fn engine_time_rolls_over_boots_and_latches_at_signed_max() {
        let mut state = UsmEngineState::default();
        state.adopt_engine_state(vec![1], 0, MAX_ENGINE_TIME - 5, Duration::from_secs(0));
        assert_eq!(
            state.current_engine_boots_and_time(Duration::from_secs(100)),
            (1, 94)
        );
        state.adopt_engine_state(
            vec![1],
            MAX_ENGINE_TIME,
            MAX_ENGINE_TIME - 5,
            Duration::from_secs(0),
        );
        assert_eq!(
            state.current_engine_boots_and_time(Duration::from_secs(100)),
            (MAX_ENGINE_TIME, MAX_ENGINE_TIME)
        );
    }

    #[test]
    fn local_engine_advances_with_anchor() {
        let engine = UsmLocalEngine {
            engine_id: vec![1],
            engine_boots: 17,
            engine_time: 900,
        };
        let (advanced, anchor) = advance_local_engine(&engine, None, Duration::from_secs(60));
        assert_eq!(anchor, Some(Duration::from_secs(60)));
        assert_eq!(advanced.engine_time, 900); // no elapsed at the anchor itself
        let (advanced2, _) = advance_local_engine(&engine, anchor, Duration::from_secs(90));
        assert_eq!(advanced2.engine_time, 930);
    }
}
