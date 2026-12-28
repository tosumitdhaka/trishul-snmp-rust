//! SNMPv3 User-based Security Model (RFC 3414 / RFC 7860).
//!
//! Provides [`UsmUser`], [`V3Config`] (including RFC 3413 proxy
//! `context_engine_id`), bounded shared [`UsmKeyCache`] and [`EngineCache`],
//! engine discovery, and `usmStatsNotInTimeWindows` recovery.

pub mod auth;
pub mod engine;
pub mod kdf;
#[path = "priv.rs"]
pub mod privacy;

use crate::util::MutexExt;
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::codec::message::SnmpVersion;
use crate::codec::pdu::{Pdu, PduKind, StandardPduKind};
use crate::codec::v3::{
    MSG_FLAG_AUTH, MSG_FLAG_PRIV, MSG_FLAG_REPORTABLE, UsmSecurityParameters, V3EncodeData,
    V3EncodeInput, V3MessageRef, decode_scoped_pdu_ref, decode_v3_message_ref, encode_scoped_pdu,
    encode_v3_message, encode_v3_message_with_auth_offset,
};
use crate::error::{EngineReport, Error, ProtocolError};
use crate::security::usm::auth::CompiledAuthKey;
pub use crate::security::usm::engine::{
    CachedEngineState, EngineCache, UsmKeyCache, UsmLocalEngine,
};
use crate::security::usm::engine::{
    CompiledUsmKeys, KeyMaterial, UsmEngineState, advance_local_engine,
};
use crate::security::usm::kdf::{
    AuthProtocol, PrivProtocol, auth_enabled, auth_localized_key_length, auth_tag_length,
    localize_ku,
};
use crate::security::usm::privacy::CompiledPrivCipher;
use crate::security::{RawExchange, UnwrapOutcome};
use crate::time::{Clock, Rng, SystemClock, SystemRng};
use crate::transport::dispatcher::RetryPolicy;
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;
use crate::types::varbind::VarBind;

/// Maximum message size declared by this implementation's sends.
const MAX_MSG_SIZE: i64 = 65507;
pub(crate) use crate::types::oid::well_known::{NOT_IN_TIME_WINDOWS_OID, UNKNOWN_ENGINE_IDS_OID};
/// RFC 3414 §2.2.2 / §3.2.7b latched engineBoots sentinel and time-window half-width.
const MAX_ENGINE_BOOTS: u32 = 2_147_483_647;
const TIME_WINDOW_SECONDS: u32 = 150;

/// An auth key: either a passphrase to localize (RFC 3414 §2.6) or an
/// already-localized key of exactly the protocol's digest length.
///
/// `Debug` is redacted — key material never appears in formatted output.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthKey {
    /// Passphrase; localized at message time (cached per engine).
    Passphrase(Zeroizing<Vec<u8>>),
    /// Already-localized key bytes.
    Localized(Zeroizing<Vec<u8>>),
}

impl AuthKey {
    /// Wraps a passphrase in [`Zeroizing`].
    #[must_use]
    pub fn passphrase(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Passphrase(Zeroizing::new(bytes.into()))
    }

    /// Wraps already-localized key bytes in [`Zeroizing`].
    #[must_use]
    pub fn localized(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Localized(Zeroizing::new(bytes.into()))
    }
}

/// A privacy key: passphrase or already-localized bytes.
///
/// `Debug` is redacted — key material never appears in formatted output.
#[derive(Clone, PartialEq, Eq)]
pub enum PrivKey {
    /// Passphrase; localized at message time.
    Passphrase(Zeroizing<Vec<u8>>),
    /// Already-localized key bytes.
    Localized(Zeroizing<Vec<u8>>),
}

impl PrivKey {
    /// Wraps a passphrase in [`Zeroizing`].
    #[must_use]
    pub fn passphrase(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Passphrase(Zeroizing::new(bytes.into()))
    }

    /// Wraps already-localized key bytes in [`Zeroizing`].
    #[must_use]
    pub fn localized(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Localized(Zeroizing::new(bytes.into()))
    }
}

/// SNMPv3 USM security level (RFC 3414).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsmSecurityLevel {
    /// No authentication, no privacy.
    NoAuthNoPriv,
    /// Authentication, no privacy.
    AuthNoPriv,
    /// Authentication and privacy.
    AuthPriv,
}

/// Construction-validated USM credentials.
///
/// `Debug` is redacted — passphrases and key material never appear in
/// formatted output.
#[derive(Clone)]
pub struct UsmUser {
    username: String,
    auth_protocol: AuthProtocol,
    auth_key: AuthKey,
    priv_protocol: PrivProtocol,
    priv_key: PrivKey,
}

impl std::fmt::Debug for AuthKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("AuthKey::Passphrase(<redacted>)"),
            Self::Localized(_) => f.write_str("AuthKey::Localized(<redacted>)"),
        }
    }
}

impl std::fmt::Debug for PrivKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("PrivKey::Passphrase(<redacted>)"),
            Self::Localized(_) => f.write_str("PrivKey::Localized(<redacted>)"),
        }
    }
}

impl std::fmt::Debug for UsmUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsmUser")
            .field("username", &self.username)
            .field("auth_protocol", &self.auth_protocol)
            .field("auth_key", &"<redacted>")
            .field("priv_protocol", &self.priv_protocol)
            .field("priv_key", &"<redacted>")
            .finish()
    }
}

impl UsmUser {
    /// Validates key material at construction, mirroring the reference's
    /// `__post_init__`: a non-NONE auth protocol requires key
    /// material, and a localized auth key must be exactly the digest length.
    pub fn new(
        username: String,
        auth_protocol: AuthProtocol,
        auth_key: AuthKey,
        priv_protocol: PrivProtocol,
        priv_key: PrivKey,
    ) -> Result<Self, Error> {
        let localized_len = crate::security::usm::kdf::auth_localized_key_length(auth_protocol);
        match &auth_key {
            AuthKey::Passphrase(passphrase) => {
                if auth_enabled(auth_protocol) && passphrase.is_empty() {
                    return Err(Error::InvalidInput(format!(
                        "auth_key: empty/missing key with auth_protocol={auth_protocol:?};                          supply a passphrase or a {localized_len}-octet localized key"
                    )));
                }
            }
            AuthKey::Localized(key) => {
                if auth_enabled(auth_protocol) && key.len() != localized_len {
                    return Err(Error::InvalidInput(format!(
                        "auth_key: localized key must be {localized_len} octets for                          auth_protocol={auth_protocol:?}, got {}",
                        key.len()
                    )));
                }
            }
        }
        if priv_protocol != PrivProtocol::None {
            if !auth_enabled(auth_protocol) {
                return Err(Error::InvalidInput(
                    "SNMPv3 privacy requires authentication (noAuthPriv is invalid)".to_string(),
                ));
            }
            let min_localized = auth_localized_key_length(auth_protocol)
                .min(privacy::priv_key_length(priv_protocol)?);
            match &priv_key {
                PrivKey::Passphrase(passphrase) if passphrase.is_empty() => {
                    return Err(Error::InvalidInput(format!(
                        "priv_key: empty/missing key with priv_protocol={priv_protocol:?};                          supply a passphrase"
                    )));
                }
                PrivKey::Localized(key) if key.is_empty() || key.len() < min_localized => {
                    return Err(Error::InvalidInput(format!(
                        "priv_key: localized key must be at least {min_localized} octets for                          auth_protocol={auth_protocol:?}, priv_protocol={priv_protocol:?}, got {}",
                        key.len()
                    )));
                }
                _ => {}
            }
        }
        Ok(Self {
            username,
            auth_protocol,
            auth_key,
            priv_protocol,
            priv_key,
        })
    }

    /// Creates a `noAuthNoPriv` user.
    #[must_use]
    pub fn no_auth_no_priv(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            auth_protocol: AuthProtocol::None,
            auth_key: AuthKey::Passphrase(Zeroizing::new(Vec::new())),
            priv_protocol: PrivProtocol::None,
            priv_key: PrivKey::Passphrase(Zeroizing::new(Vec::new())),
        }
    }

    /// Creates an `authNoPriv` user.
    pub fn auth_no_priv(
        username: impl Into<String>,
        auth_protocol: AuthProtocol,
        auth_key: AuthKey,
    ) -> Result<Self, Error> {
        Self::new(
            username.into(),
            auth_protocol,
            auth_key,
            PrivProtocol::None,
            PrivKey::Passphrase(Zeroizing::new(Vec::new())),
        )
    }

    /// Creates an `authPriv` user.
    pub fn auth_priv(
        username: impl Into<String>,
        auth_protocol: AuthProtocol,
        auth_key: AuthKey,
        priv_protocol: PrivProtocol,
        priv_key: PrivKey,
    ) -> Result<Self, Error> {
        Self::new(
            username.into(),
            auth_protocol,
            auth_key,
            priv_protocol,
            priv_key,
        )
    }

    /// The USM username.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The authentication protocol.
    #[must_use]
    pub fn auth_protocol(&self) -> AuthProtocol {
        self.auth_protocol
    }

    /// The authentication key material.
    #[must_use]
    pub fn auth_key(&self) -> &AuthKey {
        &self.auth_key
    }

    /// The privacy protocol.
    #[must_use]
    pub fn priv_protocol(&self) -> PrivProtocol {
        self.priv_protocol
    }

    /// The privacy key material.
    #[must_use]
    pub fn priv_key(&self) -> &PrivKey {
        &self.priv_key
    }

    /// The effective USM security level.
    #[must_use]
    pub fn security_level(&self) -> UsmSecurityLevel {
        if !auth_enabled(self.auth_protocol) {
            UsmSecurityLevel::NoAuthNoPriv
        } else if self.priv_protocol == PrivProtocol::None {
            UsmSecurityLevel::AuthNoPriv
        } else {
            UsmSecurityLevel::AuthPriv
        }
    }
}

/// Shared v3 client configuration (its own struct per the de-boilerplate
/// audit: user + context, no community fields).
#[derive(Clone)]
pub struct V3Config {
    /// Remote host.
    pub host: String,
    /// Remote UDP port.
    pub port: u16,
    /// USM user credentials.
    pub user: UsmUser,
    /// Context name carried in the ScopedPDU.
    pub context_name: Vec<u8>,
    /// Optional ScopedPDU `contextEngineID` override (RFC 3413 proxy polling).
    /// When `None`, the authoritative engine ID is used.
    pub context_engine_id: Option<Vec<u8>>,
    /// Optional sender-authoritative engine for traps; `None` means peer
    /// discovery only.
    pub local_engine: Option<UsmLocalEngine>,
    /// Per-attempt response timeout.
    pub timeout: Duration,
    /// Retries after the initial attempt.
    pub retries: u32,
    /// Retry backoff policy (default `Fixed { delay: Duration::ZERO }`).
    pub retry_policy: RetryPolicy,
    /// Clock seam — engine-time anchors advance with it.
    pub clock: Arc<dyn Clock>,
    /// Randomness seam.
    pub rng: Arc<dyn Rng>,
    /// Optional fleet-shared Ku cache across sessions.
    pub key_cache: Option<UsmKeyCache>,
    /// Optional fleet-shared peer engine discovery cache keyed by `(host, port)`.
    pub engine_cache: Option<Arc<EngineCache>>,
}

impl V3Config {
    /// Creates an SNMPv3 client configuration targeting `host` on port `161`.
    #[must_use]
    pub fn new(host: impl Into<String>, user: UsmUser) -> Self {
        Self {
            host: host.into(),
            port: 161,
            user,
            context_name: Vec::new(),
            context_engine_id: None,
            local_engine: None,
            timeout: Duration::from_secs(2),
            retries: 1,
            retry_policy: RetryPolicy::default(),
            clock: Arc::new(SystemClock),
            rng: Arc::new(SystemRng),
            key_cache: None,
            engine_cache: None,
        }
    }

    /// Creates an SNMPv3 notifier configuration targeting `host` on trap port `162`.
    #[must_use]
    pub fn for_notifier(host: impl Into<String>, user: UsmUser) -> Self {
        Self::new(host, user).with_port(162)
    }

    /// Sets the remote UDP port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets the ScopedPDU `contextName`.
    #[must_use]
    pub fn with_context_name(mut self, context_name: impl Into<Vec<u8>>) -> Self {
        self.context_name = context_name.into();
        self
    }

    /// Sets the local authoritative engine (used for outbound v3 traps).
    #[must_use]
    pub fn with_local_engine(mut self, local_engine: UsmLocalEngine) -> Self {
        self.local_engine = Some(local_engine);
        self
    }

    /// Sets the per-attempt timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the retry count after the initial attempt.
    #[must_use]
    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    /// Sets the clock seam.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the randomness seam.
    #[must_use]
    pub fn with_rng(mut self, rng: Arc<dyn Rng>) -> Self {
        self.rng = rng;
        self
    }

    /// Overrides the ScopedPDU `contextEngineID` (RFC 3413 proxy polling / `-E`).
    #[must_use]
    pub fn with_context_engine_id(mut self, context_engine_id: impl Into<Vec<u8>>) -> Self {
        self.context_engine_id = Some(context_engine_id.into());
        self
    }

    /// Sets the retry backoff policy applied between timed-out attempts.
    #[must_use]
    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Shares a fleet-wide [`UsmKeyCache`] across sessions.
    #[must_use]
    pub fn with_key_cache(mut self, key_cache: UsmKeyCache) -> Self {
        self.key_cache = Some(key_cache);
        self
    }

    /// Shares a fleet-wide [`EngineCache`] across sessions targeting the same agents.
    #[must_use]
    pub fn with_engine_cache(mut self, engine_cache: Arc<EngineCache>) -> Self {
        self.engine_cache = Some(engine_cache);
        self
    }
}

impl std::fmt::Debug for V3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V3Config")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("context_name", &self.context_name)
            .field("context_engine_id", &self.context_engine_id)
            .field("local_engine", &self.local_engine)
            .field("timeout", &self.timeout)
            .field("retries", &self.retries)
            .field("retry_policy", &self.retry_policy)
            .finish()
    }
}

// A real discovered engine ID fits in 32 bytes (RFC 3411). The snapshot
// borrows only wrap-local scratch, never the model state or its lock guard.
const INLINE_PEER_ID_BYTES: usize = 32;

struct OutboundEngine<'a> {
    engine_id: Cow<'a, [u8]>,
    engine_boots: u32,
    engine_time: u32,
}

/// The USM security model.
///
/// Interior mutability: all engine state lives behind one `std::sync::Mutex`
/// and every method takes `&self`. **Module rule**: no method holds the lock
/// guard across an await point — `prepare` builds its probe under the lock,
/// drops it, then awaits the dispatcher.
pub struct UsmModel {
    /// The configured user.
    pub user: UsmUser,
    /// Context name for outbound ScopedPDUs.
    pub context_name: Vec<u8>,
    /// Optional ScopedPDU `contextEngineID` override (RFC 3413 proxy polling).
    pub context_engine_id: Option<Vec<u8>>,
    /// Optional sender-authoritative engine (traps).
    pub local_engine: Option<UsmLocalEngine>,
    /// Shared peer/local engine state.
    state: Mutex<UsmEngineState>,
    /// Optional fleet-shared peer engine discovery cache bound to `(host, port)`.
    engine_cache: Option<(Arc<EngineCache>, String, u16)>,
    /// Clock for monotonic engine-time anchors.
    clock: Arc<dyn Clock>,
    /// RNG for privacy salts (AES salt; CBC salt first-octet tweak).
    rng: Arc<dyn Rng>,
}

impl Clone for UsmModel {
    fn clone(&self) -> Self {
        let state = self.state.lock_unpoisoned().clone();
        Self {
            user: self.user.clone(),
            context_name: self.context_name.clone(),
            context_engine_id: self.context_engine_id.clone(),
            local_engine: self.local_engine.clone(),
            state: Mutex::new(state),
            engine_cache: self.engine_cache.clone(),
            clock: Arc::clone(&self.clock),
            rng: Arc::clone(&self.rng),
        }
    }
}

impl UsmModel {
    /// Creates a model. `clock` anchors engine-time advancement; `rng` feeds
    /// privacy salt generation (§7: AES salt + the CBC salt first-octet tweak).
    #[must_use]
    pub fn new(
        user: UsmUser,
        context_name: Vec<u8>,
        local_engine: Option<UsmLocalEngine>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
    ) -> Self {
        Self {
            user,
            context_name,
            context_engine_id: None,
            local_engine,
            state: Mutex::new(UsmEngineState::default()),
            engine_cache: None,
            clock,
            rng,
        }
    }

    /// Overrides the ScopedPDU `contextEngineID` (RFC 3413 proxy polling).
    #[must_use]
    pub fn with_context_engine_id(mut self, context_engine_id: Vec<u8>) -> Self {
        self.context_engine_id = Some(context_engine_id);
        self
    }

    /// Attaches a shared fleet [`UsmKeyCache`] to this model.
    #[must_use]
    pub fn with_key_cache(self, key_cache: UsmKeyCache) -> Self {
        {
            let mut state = self.state.lock_unpoisoned();
            state.ku_cache = key_cache;
        }
        self
    }

    /// Attaches a shared fleet [`EngineCache`] scoped to `(host, port)`.
    #[must_use]
    pub fn with_engine_cache(
        mut self,
        engine_cache: Arc<EngineCache>,
        host: String,
        port: u16,
    ) -> Self {
        self.engine_cache = Some((engine_cache, host, port));
        self
    }

    /// Whether peer engine discovery has populated authoritative state.
    #[must_use]
    pub fn peer_engine_discovered(&self) -> bool {
        !self.state.lock_unpoisoned().peer_engine_id.is_empty()
    }

    /// Directly adopts peer engine state (used by discovery and the loopback
    /// conformance harness).
    pub fn adopt_engine_state(&self, engine_id: Vec<u8>, boots: u32, time: u32) {
        let mut state = self.state.lock_unpoisoned();
        state.adopt_engine_state(engine_id, boots, time, self.clock.monotonic());
    }

    /// The peer engine id (test/diagnostic surface).
    #[must_use]
    pub fn peer_engine_id(&self) -> Vec<u8> {
        self.state.lock_unpoisoned().peer_engine_id.clone()
    }

    // ── SecurityModel protocol ────────────────────────────────────────────

    /// Encodes a PDU into an SNMPv3 USM message.
    ///
    /// Locks `self.state` once to snapshot `(engine, msg_id, salt, compiled_keys)`,
    /// then performs all BER encoding and crypto outside the mutex.
    pub fn wrap_pdu(&self, pdu: &Pdu) -> Result<Vec<u8>, Error> {
        self.wrap_pdu_with_msg_id(pdu).map(|(raw, _)| raw)
    }

    /// Encodes a PDU into an SNMPv3 USM message and returns `(wire_bytes, msg_id)`.
    pub(crate) fn wrap_pdu_with_msg_id(&self, pdu: &Pdu) -> Result<(Vec<u8>, u32), Error> {
        let now = self.clock.monotonic();
        let flags = msg_flags(
            pdu.kind(),
            self.user.auth_protocol(),
            self.user.priv_protocol(),
        );
        let priv_proto = self.user.priv_protocol();
        let mut peer_id = [0; INLINE_PEER_ID_BYTES];
        let (engine, msg_id, salt, compiled) = {
            let mut state = self.state.lock_unpoisoned();
            let engine = self.select_outbound_engine(pdu.kind(), &mut state, now, &mut peer_id)?;
            let msg_id = state.next_msg_id();
            let compiled = self.compiled_keys(&engine.engine_id, &mut state)?;
            let salt = match priv_proto {
                PrivProtocol::None => [0u8; 8],
                PrivProtocol::Des3Ede => {
                    privacy::fresh_cbc_salt(&*self.rng, &mut state.last_cbc_salt_first_octet)
                }
                _ => privacy::fresh_aes_salt(&*self.rng),
            };
            (engine, msg_id, salt, compiled)
        };

        let ctx_engine_id = self
            .context_engine_id
            .as_deref()
            .unwrap_or(&engine.engine_id);
        let mut scoped;
        let padded_ct;
        let (data, priv_params): (V3EncodeData<'_>, &[u8]) =
            if let Some(cipher) = &compiled.priv_cipher {
                scoped = encode_scoped_pdu(ctx_engine_id, &self.context_name, pdu)?;
                padded_ct = cipher.encrypt_scoped_pdu_raw(
                    &mut scoped,
                    engine.engine_boots,
                    engine.engine_time,
                    &salt,
                );
                (
                    V3EncodeData::Ciphertext(padded_ct.as_deref().unwrap_or(&scoped)),
                    &salt,
                )
            } else {
                (
                    V3EncodeData::Plaintext {
                        context_engine_id: ctx_engine_id,
                        context_name: &self.context_name,
                        pdu,
                    },
                    &[],
                )
            };

        let auth_len = compiled.auth.tag_len();
        let (mut raw, auth_offset) = encode_v3_message_with_auth_offset(
            &V3EncodeInput {
                msg_id: i64::from(msg_id),
                msg_max_size: MAX_MSG_SIZE,
                flags,
                engine_id: &engine.engine_id,
                engine_boots: i64::from(engine.engine_boots),
                engine_time: i64::from(engine.engine_time),
                username: self.user.username.as_bytes(),
                priv_params,
                data,
            },
            auth_len,
        )?;
        compiled.auth.stamp_in_place(&mut raw, auth_offset)?;
        Ok((raw, msg_id))
    }

    /// Validates an inbound datagram and extracts the PDU.
    ///
    /// Structurally invalid v3 datagrams, foreign users/engines, and encrypted
    /// messages with wrong keys map to [`UnwrapOutcome::NotForUs`] — never
    // [`UnwrapOutcome::Malformed`], which is community-codec-only (usm.py:
    /// 347–350, 382–389). HMAC failures map to [`UnwrapOutcome::AuthFailed`]
    /// (never swallowed); adopted engine-recovery reports map to
    /// [`UnwrapOutcome::EngineRecoveryPending`].
    pub fn unwrap_message(&self, data: &[u8]) -> UnwrapOutcome {
        let view = match decode_v3_message_ref(data) {
            Ok(view) => view,
            Err(_) => return UnwrapOutcome::NotForUs,
        };
        if view.usm_params.username != self.user.username.as_bytes() {
            return UnwrapOutcome::NotForUs;
        }
        let actual_auth = (view.msg_flags & MSG_FLAG_AUTH) != 0;
        let actual_priv = (view.msg_flags & MSG_FLAG_PRIV) != 0;
        let expected_auth = auth_enabled(self.user.auth_protocol());
        let expected_priv = self.user.priv_protocol() != PrivProtocol::None;
        if actual_priv && !actual_auth {
            return UnwrapOutcome::NotForUs;
        }
        if actual_auth != expected_auth {
            return UnwrapOutcome::NotForUs;
        }
        if !expected_priv && actual_priv {
            return UnwrapOutcome::NotForUs;
        }
        let Ok(inbound_boots) = u32::try_from(view.usm_params.engine_boots) else {
            return UnwrapOutcome::NotForUs;
        };
        let Ok(inbound_time) = u32::try_from(view.usm_params.engine_time) else {
            return UnwrapOutcome::NotForUs;
        };

        let (compiled, time_snapshot) = {
            let mut state = self.state.lock_unpoisoned();
            let peer_empty = state.peer_engine_id.is_empty();
            if !peer_empty && view.usm_params.engine_id != state.peer_engine_id.as_slice() {
                return UnwrapOutcome::NotForUs;
            }
            if actual_auth {
                if inbound_boots >= MAX_ENGINE_BOOTS {
                    return UnwrapOutcome::NotForUs;
                }
                if !peer_empty && inbound_boots < state.peer_engine_boots {
                    return UnwrapOutcome::NotForUs;
                }
            }
            let compiled = if actual_auth || actual_priv {
                match self.compiled_keys(view.usm_params.engine_id, &mut state) {
                    Ok(keys) => Some(keys),
                    Err(_) => return UnwrapOutcome::NotForUs,
                }
            } else {
                None
            };
            let time_snapshot = if actual_auth {
                let now = self.clock.monotonic();
                let (expected_boots, expected_time) = state.current_engine_boots_and_time(now);
                Some((peer_empty, expected_boots, expected_time, now))
            } else {
                None
            };
            (compiled, time_snapshot)
        };

        if actual_auth
            && let Some(ref keys) = compiled
            && keys
                .auth
                .verify(data, view.auth_params_offset, view.usm_params.auth_params)
                .is_err()
        {
            return UnwrapOutcome::AuthFailed;
        }

        let plaintext: Cow<'_, [u8]> = if actual_priv {
            let Some(ref keys) = compiled else {
                return UnwrapOutcome::NotForUs;
            };
            let Some(ref cipher) = keys.priv_cipher else {
                return UnwrapOutcome::NotForUs;
            };
            match cipher.decrypt_msg_data(
                view.msg_data_bytes,
                inbound_boots,
                inbound_time,
                view.usm_params.priv_params,
            ) {
                Ok(plain) => Cow::Owned(plain),
                Err(_) => return UnwrapOutcome::NotForUs,
            }
        } else {
            // If privacy is configured but the peer sent plaintext (MSG_FLAG_PRIV == 0),
            // allow it ONLY for an authenticated usmStatsNotInTimeWindows REPORT
            // (RFC 3414 §3.2.7a/8b).
            Cow::Borrowed(view.msg_data_bytes)
        };

        let pdu = match decode_scoped_pdu_ref(&plaintext) {
            Ok((_engine_id, _context, pdu)) => pdu,
            Err(_) => return UnwrapOutcome::NotForUs,
        };
        if expected_priv && !actual_priv {
            let is_not_in_time_windows = pdu.kind() == PduKind::Report
                && pdu
                    .varbinds()
                    .iter()
                    .any(|vb| vb.oid.arcs() == NOT_IN_TIME_WINDOWS_OID);
            if !(actual_auth && is_not_in_time_windows) {
                return UnwrapOutcome::NotForUs;
            }
        }
        if pdu.kind() == PduKind::Report {
            let mut state = self.state.lock_unpoisoned();
            match self.handle_report(&pdu, &view, data, &mut state) {
                Ok(true) => return UnwrapOutcome::EngineRecoveryPending,
                Ok(false) => return UnwrapOutcome::NotForUs,
                Err(Error::Protocol(err)) => return UnwrapOutcome::Malformed(err),
                Err(_) => return UnwrapOutcome::NotForUs,
            }
        }
        if let Some((peer_empty, expected_boots, expected_time, now)) = time_snapshot {
            if !peer_empty && inbound_boots == expected_boots {
                // RFC 3414 §3.2.7b: reject only when authoritative engine time
                // is more than 150s behind our local estimate; if ahead, accept
                // and advance our local engineTime estimate.
                if expected_time.saturating_sub(inbound_time) > TIME_WINDOW_SECONDS {
                    return UnwrapOutcome::NotForUs;
                }
                if inbound_time > expected_time {
                    let eid = view.usm_params.engine_id.to_vec();
                    let mut state = self.state.lock_unpoisoned();
                    let (cur_boots, cur_time) = state.current_engine_boots_and_time(now);
                    if inbound_boots > cur_boots
                        || (inbound_boots == cur_boots && inbound_time > cur_time)
                    {
                        state.adopt_engine_state(eid.clone(), inbound_boots, inbound_time, now);
                        self.store_cached_engine(eid, inbound_boots, inbound_time, now);
                    }
                }
            } else if peer_empty || inbound_boots > expected_boots {
                let eid = view.usm_params.engine_id.to_vec();
                let mut state = self.state.lock_unpoisoned();
                state.adopt_engine_state(eid.clone(), inbound_boots, inbound_time, now);
                self.store_cached_engine(eid, inbound_boots, inbound_time, now);
            }
        }
        UnwrapOutcome::Ok(pdu)
    }

    /// Claims a pending engine-recovery report; `None` when none is pending.
    #[must_use]
    pub fn take_recovery(&self) -> Option<EngineReport> {
        let mut state = self.state.lock_unpoisoned();
        while let Some(key) = state.recovery_order.pop_front() {
            if let Some(report) = state.recovery_by_msg_id.remove(&key) {
                if state.recovery_by_msg_id.is_empty() {
                    state.recovery_report = None;
                }
                return Some(report);
            }
        }
        state.recovery_report.take()
    }

    /// Claims a pending engine-recovery report for a specific SNMPv3 `msg_id`.
    #[must_use]
    pub(crate) fn take_recovery_for_msg_id(&self, msg_id: u32) -> Option<EngineReport> {
        let mut state = self.state.lock_unpoisoned();
        let report = state.recovery_by_msg_id.remove(&msg_id);
        if report.is_some() {
            state.recovery_order.retain(|&id| id != msg_id);
        }
        if state.recovery_by_msg_id.is_empty() {
            state.recovery_report = None;
        }
        report
    }

    /// The SNMP version for this model.
    #[must_use]
    pub fn version(&self) -> SnmpVersion {
        SnmpVersion::V3
    }

    // ── listener/offline decode support (← notify/v3.py helpers) ─────────────

    /// The truncated-HMAC tag length for the configured auth protocol.
    #[must_use]
    pub fn auth_tag_len(&self) -> usize {
        auth_tag_length(self.user.auth_protocol())
    }

    /// Verifies the HMAC over a received datagram using the configured user's
    /// key for `engine_id`. Key derivation
    /// runs under the lock; the CPU-bound verification happens outside it.
    pub fn verify_auth(
        &self,
        data: &[u8],
        offset: usize,
        received_tag: &[u8],
        engine_id: &[u8],
    ) -> Result<(), Error> {
        if !auth_enabled(self.user.auth_protocol()) {
            return Ok(());
        }
        let compiled = {
            let mut state = self.state.lock_unpoisoned();
            self.compiled_keys(engine_id, &mut state)?
        };
        compiled.auth.verify(data, offset, received_tag)
    }

    /// Decrypts an inbound encryptedPDU for the message's authoritative engine.
    /// Negative boots/time on the
    /// wire clamp to 0, matching `unwrap_message`.
    pub fn decrypt_scoped_pdu(
        &self,
        msg_data: &[u8],
        priv_params: &[u8],
        engine_id: &[u8],
        engine_boots: i64,
        engine_time: i64,
    ) -> Result<Vec<u8>, Error> {
        let compiled = {
            let mut state = self.state.lock_unpoisoned();
            self.compiled_keys(engine_id, &mut state)?
        };
        let cipher = compiled
            .priv_cipher
            .as_ref()
            .ok_or_else(|| Error::Protocol(ProtocolError::new("no privacy protocol configured")))?;
        let boots = u32::try_from(engine_boots).map_err(|_| {
            Error::Protocol(ProtocolError::new(format!(
                "negative engine_boots in decrypt_scoped_pdu: {engine_boots}"
            )))
        })?;
        let time = u32::try_from(engine_time).map_err(|_| {
            Error::Protocol(ProtocolError::new(format!(
                "negative engine_time in decrypt_scoped_pdu: {engine_time}"
            )))
        })?;
        cipher.decrypt_msg_data(msg_data, boots, time, priv_params)
    }

    /// Encrypts an outbound ScopedPDU under `engine`'s authority, returning
    /// `(priv_params, msg_data)` where `msg_data` is the encryptedPDU OCTET
    /// STRING TLV. Used by the
    /// listener's inform RESPONSE path.
    pub fn encrypt_scoped_pdu(
        &self,
        scoped: &[u8],
        engine: &UsmLocalEngine,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let (compiled, salt) = {
            let mut state = self.state.lock_unpoisoned();
            let compiled = self.compiled_keys(&engine.engine_id, &mut state)?;
            let salt = if self.user.priv_protocol() == PrivProtocol::Des3Ede {
                privacy::fresh_cbc_salt(&*self.rng, &mut state.last_cbc_salt_first_octet)
            } else {
                privacy::fresh_aes_salt(&*self.rng)
            };
            (compiled, salt)
        };
        let cipher = compiled
            .priv_cipher
            .as_ref()
            .ok_or_else(|| Error::Protocol(ProtocolError::new("no privacy protocol configured")))?;
        let mut buf = scoped.to_vec();
        let msg_data = cipher.encrypt_scoped_pdu_tlv(
            &mut buf,
            engine.engine_boots,
            engine.engine_time,
            &salt,
        )?;
        Ok((salt.to_vec(), msg_data))
    }

    /// Splices the computed HMAC into a message whose auth placeholder is
    /// already zero-filled. Used by the
    /// inform RESPONSE path and loopback test fixtures.
    pub fn stamp_auth(&self, raw: &[u8], engine_id: &[u8]) -> Result<Vec<u8>, Error> {
        if !auth_enabled(self.user.auth_protocol()) {
            return Ok(raw.to_vec());
        }
        let compiled = {
            let mut state = self.state.lock_unpoisoned();
            self.compiled_keys(engine_id, &mut state)?
        };
        let (offset, auth_len) = crate::codec::v3::locate_auth_params_span(raw)?;
        let tag_len = compiled.auth.tag_len();
        if auth_len != tag_len {
            return Err(Error::Protocol(ProtocolError::new(format!(
                "auth_params length {auth_len} does not match expected tag length {tag_len}"
            ))));
        }
        let mut out = raw.to_vec();
        compiled.auth.stamp_in_place(&mut out, offset)?;
        Ok(out)
    }

    /// Builds the RFC 3414 discovery probe this model would send
    /// (← `_build_discovery_probe`); used by loopback listener fixtures to
    /// exercise the discovery REPORT path.
    pub fn build_discovery_probe(&self) -> Result<Vec<u8>, Error> {
        let msg_id = {
            let mut state = self.state.lock_unpoisoned();
            state.next_msg_id()
        };
        build_discovery_probe(msg_id)
    }

    /// Test-only: the number of passphrase→Ku derivations this model has
    /// performed (pins cross-datagram KDF reuse; cf. the reference's `_ku`
    /// monkeypatch counter).
    #[cfg(test)]
    pub(crate) fn kdf_calls(&self) -> u64 {
        self.state.lock_unpoisoned().kdf_calls
    }

    // ── engine discovery ──────────────────────────────────────────────────

    /// Performs RFC 3414 engine discovery: sends a noAuthNoPriv probe with an
    /// empty engine_id and parses the REPORT response.
    ///
    /// The probe is built under the lock, which is released before awaiting
    /// the dispatcher (module rule).
    fn store_cached_engine(
        &self,
        engine_id: Vec<u8>,
        engine_boots: u32,
        engine_time: u32,
        monotonic_ref: Duration,
    ) {
        if let Some((ref cache, ref host, port)) = self.engine_cache {
            cache.insert(
                host.clone(),
                port,
                CachedEngineState {
                    engine_id,
                    engine_boots,
                    engine_time,
                    monotonic_ref,
                },
            );
        }
    }

    pub(crate) async fn prepare(&self, exchange: &dyn RawExchange) -> Result<(), Error> {
        if let Some((ref cache, ref host, port)) = self.engine_cache
            && let Some(cached) = cache.get(host, port)
        {
            crate::log::debug!(
                host = %host,
                port,
                engine_boots = cached.engine_boots,
                engine_time = cached.engine_time,
                "using cached SNMPv3 peer engine state"
            );
            let mut state = self.state.lock_unpoisoned();
            state.adopt_engine_state(
                cached.engine_id,
                cached.engine_boots,
                cached.engine_time,
                cached.monotonic_ref,
            );
            return Ok(());
        }
        self.run_discovery_probe(exchange).await
    }

    /// Clears cached peer engine state (including any shared [`EngineCache`]
    /// entry) and runs a fresh RFC 3414 discovery probe.
    pub(crate) async fn rediscover_engine(&self, exchange: &dyn RawExchange) -> Result<(), Error> {
        {
            let mut state = self.state.lock_unpoisoned();
            state.clear_peer_state();
        }
        if let Some((ref cache, ref host, port)) = self.engine_cache {
            cache.remove(host, port);
            crate::log::debug!(
                host = %host,
                port,
                "invalidated cached SNMPv3 engine state for rediscovery"
            );
        }
        self.run_discovery_probe(exchange).await
    }

    async fn run_discovery_probe(&self, exchange: &dyn RawExchange) -> Result<(), Error> {
        let (msg_id, probe) = {
            let mut state = self.state.lock_unpoisoned();
            let msg_id = state.next_msg_id();
            (msg_id, build_discovery_probe(msg_id)?)
        };
        crate::log::debug!(msg_id, "sending SNMPv3 RFC 3414 engine discovery probe");
        let response = exchange.send_raw_and_receive(&probe).await?;
        self.parse_discovery_response(&response, msg_id)
    }

    fn parse_discovery_response(&self, data: &[u8], expected_msg_id: u32) -> Result<(), Error> {
        let view = decode_v3_message_ref(data).map_err(|error| {
            Error::Protocol(ProtocolError::new(format!(
                "Engine discovery: invalid response: {error}"
            )))
        })?;
        if view.msg_id != i64::from(expected_msg_id) {
            return Err(Error::Protocol(ProtocolError::new(format!(
                "Engine discovery: REPORT msgID {} does not match probe msgID {expected_msg_id}",
                view.msg_id
            ))));
        }
        let (_engine_id, _context, pdu) =
            decode_scoped_pdu_ref(view.msg_data_bytes).map_err(|error| {
                Error::Protocol(ProtocolError::new(format!(
                    "Engine discovery: cannot decode ScopedPDU: {error}"
                )))
            })?;
        if pdu.kind() != PduKind::Report {
            return Err(Error::Protocol(ProtocolError::new(format!(
                "Engine discovery: expected REPORT PDU (0xa8), found 0x{:02x}",
                pdu.kind().to_raw_tag()
            ))));
        }
        let p = &view.usm_params;
        if !(5..=32).contains(&p.engine_id.len()) {
            return Err(Error::Protocol(ProtocolError::new(format!(
                "Engine discovery: REPORT engineID length {} out of RFC 3411 bounds 5..=32",
                p.engine_id.len()
            ))));
        }
        let boots = u32::try_from(p.engine_boots).map_err(|_| {
            Error::Protocol(ProtocolError::new("Engine discovery: negative engineBoots"))
        })?;
        let time = u32::try_from(p.engine_time).map_err(|_| {
            Error::Protocol(ProtocolError::new("Engine discovery: negative engineTime"))
        })?;
        let now = self.clock.monotonic();
        {
            let mut state = self.state.lock_unpoisoned();
            state.adopt_engine_state(p.engine_id.to_vec(), boots, time, now);
        }
        // The receive buffer goes away after discovery. Only a configured fleet
        // cache needs an owned copy in addition to the model's peer identity.
        if self.engine_cache.is_some() {
            self.store_cached_engine(p.engine_id.to_vec(), boots, time, now);
        }
        crate::log::debug!(
            engine_id_len = p.engine_id.len(),
            engine_boots = boots,
            engine_time = time,
            "completed SNMPv3 engine discovery"
        );
        Ok(())
    }

    // ── engine selection / recovery ────────────────────────────────────────

    fn select_outbound_engine<'a>(
        &self,
        kind: PduKind,
        state: &mut UsmEngineState,
        now: Duration,
        peer_id: &'a mut [u8; INLINE_PEER_ID_BYTES],
    ) -> Result<OutboundEngine<'a>, Error> {
        if kind == PduKind::SnmpV2Trap {
            let local = self.local_engine.as_ref().ok_or_else(|| {
                Error::Protocol(ProtocolError::new(
                    "SNMPv3 traps require local_engine authoritative state \
                     (engine_id, engine_boots, engine_time)",
                ))
            })?;
            let (advanced, anchor) = advance_local_engine(local, state.local_engine_anchor, now);
            state.local_engine_anchor = anchor;
            return Ok(OutboundEngine {
                engine_id: Cow::Owned(advanced.engine_id),
                engine_boots: advanced.engine_boots,
                engine_time: advanced.engine_time,
            });
        }
        if state.peer_engine_id.is_empty() {
            return Err(Error::Protocol(ProtocolError::new(
                "SNMPv3 USM engine discovery has not completed; cannot wrap request",
            )));
        }
        let (engine_boots, engine_time) = state.current_engine_boots_and_time(now);
        let id = state.peer_engine_id.as_slice();
        let engine_id = if let Some(buf) = peer_id.get_mut(..id.len()) {
            buf.copy_from_slice(id);
            Cow::Borrowed(&*buf)
        } else {
            // Preserve unrestricted IDs accepted via public direct adoption.
            Cow::Owned(id.to_vec())
        };
        Ok(OutboundEngine {
            engine_id,
            engine_boots,
            engine_time,
        })
    }

    /// Adopts peer engine state from a usmStatsNotInTimeWindows REPORT and
    /// returns whether a recovery was recorded.
    fn handle_report(
        &self,
        pdu: &Pdu,
        view: &V3MessageRef<'_>,
        data: &[u8],
        state: &mut UsmEngineState,
    ) -> Result<bool, Error> {
        let is_time_window = pdu
            .varbinds()
            .iter()
            .any(|varbind| varbind.oid.arcs() == NOT_IN_TIME_WINDOWS_OID);
        if !is_time_window {
            return Ok(false);
        }
        let engine_id = view.usm_params.engine_id.to_vec();
        if !(5..=32).contains(&engine_id.len()) {
            return Ok(false);
        }
        let engine_boots = u32::try_from(view.usm_params.engine_boots).map_err(|_| {
            Error::Protocol(ProtocolError::new(format!(
                "negative engine_boots in REPORT: {}",
                view.usm_params.engine_boots
            )))
        })?;
        let engine_time = u32::try_from(view.usm_params.engine_time).map_err(|_| {
            Error::Protocol(ProtocolError::new(format!(
                "negative engine_time in REPORT: {}",
                view.usm_params.engine_time
            )))
        })?;
        let now = self.clock.monotonic();
        state.adopt_engine_state(engine_id.clone(), engine_boots, engine_time, now);
        self.store_cached_engine(engine_id.clone(), engine_boots, engine_time, now);
        crate::log::debug!(
            engine_boots,
            engine_time,
            "adopted usmStatsNotInTimeWindows REPORT engine state"
        );
        let report = EngineReport {
            raw: data.to_vec(),
            engine_id,
            engine_boots,
            engine_time,
        };
        if let Ok(msg_id) = u32::try_from(view.msg_id) {
            if state.recovery_by_msg_id.contains_key(&msg_id) {
                state.recovery_order.retain(|&id| id != msg_id);
            } else {
                while state.recovery_by_msg_id.len() >= 64 {
                    if let Some(oldest) = state.recovery_order.pop_front() {
                        state.recovery_by_msg_id.remove(&oldest);
                    } else {
                        break;
                    }
                }
            }
            state.recovery_order.push_back(msg_id);
            state.recovery_by_msg_id.insert(msg_id, report.clone());
        }
        state.recovery_report = Some(report);
        Ok(true)
    }

    // ── key derivation ─────────────────────────────────────────────────────

    /// Returns cached [`CompiledUsmKeys`] for `engine_id`, compiling and caching
    /// them on miss.
    fn compiled_keys(
        &self,
        engine_id: &[u8],
        state: &mut UsmEngineState,
    ) -> Result<Arc<CompiledUsmKeys>, Error> {
        if let Some(ref active) = state.active_keys
            && active.engine_id == engine_id
        {
            return Ok(Arc::clone(active));
        }
        let auth = if auth_enabled(self.user.auth_protocol()) {
            let key = self.auth_key(engine_id, state)?;
            CompiledAuthKey::new(self.user.auth_protocol(), &key)
        } else {
            CompiledAuthKey::None
        };
        let priv_cipher = if self.user.priv_protocol() != PrivProtocol::None {
            let key = self.priv_key(engine_id, state)?;
            Some(CompiledPrivCipher::new(self.user.priv_protocol(), &key)?)
        } else {
            None
        };
        let compiled = Arc::new(CompiledUsmKeys {
            engine_id: engine_id.to_vec(),
            auth,
            priv_cipher,
        });
        state.active_keys = Some(Arc::clone(&compiled));
        Ok(compiled)
    }

    /// The localized HMAC key for `engine_id`.
    fn auth_key(
        &self,
        engine_id: &[u8],
        state: &mut UsmEngineState,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let protocol = self.user.auth_protocol();
        match &self.user.auth_key {
            AuthKey::Localized(key) => Ok(key.clone()),
            AuthKey::Passphrase(passphrase) => {
                if !auth_enabled(protocol) {
                    return Ok(Zeroizing::new(Vec::new()));
                }
                let cache_key = KeyMaterial::new(&[engine_id, passphrase]);
                if let Some(cached) = state.localized_cache.get(&cache_key) {
                    return Ok(cached);
                }
                let (ku, derived_now) = state.ku_cache.get_or_derive(protocol, passphrase);
                #[cfg(test)]
                if derived_now {
                    state.kdf_calls += 1;
                }
                #[cfg(not(test))]
                let _ = derived_now;
                let localized = localize_ku(&ku, engine_id, protocol);
                state.localized_cache.set(cache_key, localized.clone());
                Ok(localized)
            }
        }
    }

    /// The localized privacy key for the configured protocol at its full key
    /// length. Passphrases are localized against `engine_id`
    /// using `state.ku_cache` and cached.
    fn priv_key(
        &self,
        engine_id: &[u8],
        state: &mut UsmEngineState,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !auth_enabled(self.user.auth_protocol()) {
            return Err(Error::Protocol(ProtocolError::new(
                "Cannot derive priv key without an auth protocol",
            )));
        }
        let protocol = self.user.priv_protocol();
        if protocol == PrivProtocol::None {
            return Err(Error::Protocol(ProtocolError::new(
                "no privacy protocol configured",
            )));
        }
        match &self.user.priv_key {
            PrivKey::Localized(key) => privacy::adapt_localized_key_for_engine(
                key,
                engine_id,
                protocol,
                self.user.auth_protocol(),
            ),
            PrivKey::Passphrase(passphrase) => {
                if passphrase.is_empty() {
                    return Err(Error::Protocol(ProtocolError::new(format!(
                        "{protocol:?} privacy requires a priv_key"
                    ))));
                }
                let cache_key = KeyMaterial::new(&[&[protocol as u8], engine_id, passphrase]);
                if let Some(cached) = state.priv_key_cache.get(&cache_key) {
                    return Ok(cached);
                }
                let auth_proto = self.user.auth_protocol();
                let (ku, derived_now) = state.ku_cache.get_or_derive(auth_proto, passphrase);
                #[cfg(test)]
                if derived_now {
                    state.kdf_calls += 1;
                }
                #[cfg(not(test))]
                let _ = derived_now;
                let key =
                    privacy::localized_priv_key_from_ku(&ku, engine_id, auth_proto, protocol)?;
                state.priv_key_cache.set(cache_key, key.clone());
                Ok(key)
            }
        }
    }
}

/// Plain hash digest (RFC 3414 step 2 uses `H`, not HMAC).
/// msgFlags per PDU class: reportable only for confirmed
/// PDUs; traps and responses carry it cleared.
fn msg_flags(kind: PduKind, auth: AuthProtocol, priv_protocol: PrivProtocol) -> u8 {
    let unconfirmed = kind == PduKind::SnmpV2Trap || kind == PduKind::Response;
    let mut flags = if unconfirmed { 0 } else { MSG_FLAG_REPORTABLE };
    if auth_enabled(auth) {
        flags |= MSG_FLAG_AUTH;
    }
    if priv_protocol != PrivProtocol::None {
        flags |= MSG_FLAG_PRIV;
    }
    flags
}

/// Builds the RFC 3414 discovery probe: a noAuthNoPriv GET of
/// usmStatsUnknownUserNames.0 with empty engine parameters.
fn build_discovery_probe(msg_id: u32) -> Result<Vec<u8>, Error> {
    let pdu = Pdu::standard(
        StandardPduKind::GetRequest,
        i32::try_from(msg_id).unwrap_or(1),
        vec![VarBind::new(
            Oid::from_arcs(&UNKNOWN_ENGINE_IDS_OID).expect("fixed OID"),
            SnmpValue::Null,
        )],
    );
    let scoped = encode_scoped_pdu(b"", b"", &pdu)?;
    let usm = UsmSecurityParameters {
        engine_id: Vec::new(),
        engine_boots: 0,
        engine_time: 0,
        username: Vec::new(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    encode_v3_message(
        i64::from(msg_id),
        MAX_MSG_SIZE,
        MSG_FLAG_REPORTABLE,
        &usm,
        &scoped,
    )
    .map_err(Error::Protocol)
}

#[cfg(test)]
mod tests;
