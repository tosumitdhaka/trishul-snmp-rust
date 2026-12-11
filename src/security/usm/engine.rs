//! Peer/local engine state, compiled keys, and shared Ku cache

use crate::util::RwLockExt;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::security::usm::auth::CompiledAuthKey;
use crate::security::usm::kdf::{AuthProtocol, password_to_ku};
use crate::security::usm::privacy::CompiledPrivCipher;

/// Clamp an advanced engineTime to the signed BER INTEGER maximum
///: RFC 3414 defines engineTime as a 32-bit
/// counter, but the wire INTEGER is signed.
const MAX_ENGINE_TIME: u32 = (1 << 31) - 1;

/// Bounded-LRU capacity for localized-key derivations.
const KEY_CACHE_CAPACITY: usize = 64;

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

/// Thread-safe cache of discovered SNMPv3 peer engine states keyed by `(host, port)`.
///
/// Sharing an `Arc<EngineCache>` across sessions targeting the same agents
/// avoids repeating the RFC 3414 discovery round-trip on reconnect while
/// continuing to advance `engineTime` monotonically and updating entries on
/// `usmStatsNotInTimeWindows` recovery or explicit rediscovery.
#[derive(Clone, Default, Debug)]
pub struct EngineCache {
    inner: Arc<RwLock<HashMap<(String, u16), CachedEngineState>>>,
}

impl EngineCache {
    /// Creates an empty engine cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Looks up a cached peer engine entry for `(host, port)`.
    #[must_use]
    pub fn get(&self, host: &str, port: u16) -> Option<CachedEngineState> {
        let guard = self.inner.read_unpoisoned();
        guard
            .iter()
            .find(|((h, p), _)| *p == port && h.as_str() == host)
            .map(|(_, v)| v.clone())
    }

    /// Inserts or replaces the cached peer engine entry for `(host, port)`.
    pub fn insert(&self, host: impl Into<String>, port: u16, state: CachedEngineState) {
        self.inner
            .write_unpoisoned()
            .insert((host.into(), port), state);
    }

    /// Removes the cached entry for `(host, port)`, returning it if present.
    pub fn remove(&self, host: &str, port: u16) -> Option<CachedEngineState> {
        let mut guard = self.inner.write_unpoisoned();
        let key = guard
            .keys()
            .find(|(h, p)| *p == port && h.as_str() == host)
            .cloned()?;
        guard.remove(&key)
    }

    /// Clears all cached peer engine entries.
    pub fn clear(&self) {
        self.inner.write_unpoisoned().clear();
    }

    /// Returns the number of cached peer engine entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read_unpoisoned().len()
    }

    /// Returns `true` if no peer engine entries are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.read_unpoisoned().is_empty()
    }
}

/// Explicit sender-authoritative engine state for outbound SNMPv3 traps
///.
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

type KuCacheMap = HashMap<(AuthProtocol, KeyMaterial), Zeroizing<Vec<u8>>>;

/// Shared fleet-wide cache of engine-independent user keys (`Ku`), avoiding
/// repeated 1 MiB RFC 3414 KDF computations across sessions sharing passphrases.
#[derive(Clone, Default)]
pub struct UsmKeyCache {
    inner: Arc<RwLock<KuCacheMap>>,
}

impl std::fmt::Debug for UsmKeyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UsmKeyCache(<redacted>)")
    }
}

impl UsmKeyCache {
    /// Creates an empty shared Ku cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `(ku, derived_now)` for `(protocol, passphrase)`.
    pub(crate) fn get_or_derive(
        &self,
        protocol: AuthProtocol,
        passphrase: &[u8],
    ) -> (Zeroizing<Vec<u8>>, bool) {
        let ku_key = KeyMaterial::new(&[passphrase]);
        {
            let guard = self.inner.read_unpoisoned();
            if let Some(ku) = guard.get(&(protocol, ku_key.clone())) {
                return (ku.clone(), false);
            }
        }
        let ku = password_to_ku(passphrase, protocol);
        let mut guard = self.inner.write_unpoisoned();
        let entry = guard
            .entry((protocol, ku_key))
            .or_insert_with(|| ku.clone());
        (entry.clone(), true)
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
    /// `wrap_pdu` advance engineTime without a new discovery probe
    ///.
    pub(crate) monotonic_ref: Option<Duration>,
    /// Monotonic anchor for the local authoritative engine (traps)
    ///.
    pub(crate) local_engine_anchor: Option<Duration>,
    /// The stashed recovery report awaiting `take_recovery`.
    pub(crate) recovery_report: Option<crate::error::EngineReport>,
    /// Per-(protocol, password) engine-independent Ku cache (or fleet-shared).
    pub(crate) ku_cache: UsmKeyCache,
    /// Bounded LRU of localized auth keys keyed by `engine_id || password`.
    pub(crate) localized_cache: KeyCache,
    /// Bounded LRU of localized privacy keys keyed by `protocol || engine_id || password`
    ///.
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

    /// Record authoritative peer engine state and reset the time base
    ///. A changed engine id or a reboot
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
        self.localized_cache.clear();
        self.priv_key_cache.clear();
        self.active_keys = None;
    }

    /// Peer engine time now: discovery value plus elapsed monotonic time
    ///.
    #[inline]
    pub(crate) fn current_engine_time(&self, now: Duration) -> u32 {
        let base = u64::from(self.peer_engine_time);
        let elapsed = match self.monotonic_ref {
            Some(ref_then) => now.saturating_sub(ref_then).as_secs(),
            None => 0,
        };
        base.saturating_add(elapsed).min(u64::from(MAX_ENGINE_TIME)) as u32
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
    fn engine_time_clamps_to_signed_max() {
        let mut state = UsmEngineState::default();
        state.adopt_engine_state(vec![1], 0, MAX_ENGINE_TIME - 5, Duration::from_secs(0));
        assert_eq!(
            state.current_engine_time(Duration::from_secs(100)),
            MAX_ENGINE_TIME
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
