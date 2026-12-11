//! SnmpResponder — v1/v2c/v3 read-only responder and simulator
//! (
//! the reference's v2c-only `V2cResponder` — docs/architecture.md §8).
//!
// The receive loop follows the Phase 5 listener design: a synchronous
//! per-datagram handler running under `catch_unwind` so a panic cannot kill
//! the loop, with replies moved back into the loop for the (async) send.
//! Decode/build/encode failures are per-datagram drops — exactly the
//! reference's `continue` behavior; a transport failure
//! on the reply send surfaces out of `serve()` like the reference's re-raise
//!.

use crate::util::MutexExt;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "v3")]
use std::time::Duration;

use tokio::sync::watch;

#[cfg(test)]
use crate::codec::message::{SnmpMessage, encode_message};
use crate::codec::message::{SnmpVersion, decode_message_ref, encode_message_parts};
use crate::codec::pdu::{Pdu, PduKind};
#[cfg(feature = "v3")]
use crate::codec::v3::{MSG_FLAG_REPORTABLE, V3Message, decode_scoped_pdu};
use crate::error::Error;
#[cfg(feature = "mib")]
use crate::mib::MibBundle;
#[cfg(feature = "v3")]
use crate::security::usm::engine::advance_local_engine;
#[cfg(feature = "v3")]
use crate::security::usm::kdf::auth_enabled;
#[cfg(feature = "v3")]
use crate::security::usm::{UsmLocalEngine, UsmModel, UsmUser};
#[cfg(feature = "v3")]
use crate::server_support::v3::{
    UsmStatsCounters, V3DecodedDatagram, V3ResponseContext, decode_v3_auth_priv,
    encode_discovery_report_with_count, encode_not_in_time_windows_report,
    encode_unknown_engine_id_report, encode_v3_response, is_discovery_probe,
};
use crate::server_support::{community_allowed, peek_message_version, run_isolated_with_panic};
use crate::target::IntoTarget;
use crate::time::{Clock, Rng, SystemClock, SystemRng};
use crate::transport::udp::{ReceivedDatagram, UdpServer};
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;
use crate::types::varbind::{ErrorStatus, VarBind};

pub mod rules;
pub mod sources;

pub use crate::responder::rules::{
    CounterRule, CounterValueType, RandomNumericRule, RandomValueType, SimulationRule,
    TimestampRule, TimestampValueType, UptimeRule,
};
pub use crate::responder::sources::{
    CallbackObjectSource, InMemoryObjectSource, ObjectInput, ObjectValue, ResponderSource,
};

/// The responder's default GETBULK repetition cap.
const DEFAULT_MAX_BULK_REPETITIONS: u32 = 1000;
/// The responder's default maximum encoded response size.
const DEFAULT_MAX_RESPONSE_BYTES: usize = 65507;
/// The RFC 3414 §3.2 step-8 time-window half-width: a request's
/// msgAuthoritativeEngineTime must be within ±150 s of the local
/// snmpEngineTime (the listener's replay window, notify/replay.rs:14).
#[cfg(feature = "v3")]
const TIME_WINDOW_SECONDS: u32 = 150;
/// Capacity of the recent-panic message drain (oldest dropped).
const RECENT_PANICS_CAP: usize = 32;

/// Lookup backend for [`SnmpResponder`].
pub enum ResponderBackend {
    /// Built-in mutable in-memory object store seeded with `objects`.
    InMemory(Vec<ObjectInput>),
    /// Caller-supplied lookup source.
    Custom(Arc<dyn ResponderSource>),
}

/// SNMPv3 credentials and authoritative local engine for [`SnmpResponder`].
#[cfg(feature = "v3")]
#[derive(Clone, Debug)]
pub struct V3ResponderCredentials {
    /// Authorized USM user.
    pub user: UsmUser,
    /// Authoritative local engine state.
    pub local_engine: UsmLocalEngine,
}

/// Responder configuration (§5.7).
pub struct ResponderConfig {
    /// Bind host (default `0.0.0.0`).
    pub host: String,
    /// Bind port (0 = ephemeral).
    pub port: u16,
    /// Community allow-list for v1/v2c; `None` allows every community.
    pub communities: Option<Vec<Vec<u8>>>,
    /// Lookup backend (in-memory store or custom source).
    pub backend: ResponderBackend,
    /// MIB bundle resolving symbolic `objects`/`set_object` targets.
    #[cfg(feature = "mib")]
    pub bundle: Option<MibBundle>,
    // GETBULK repetition cap (server.py:33; a huge wire value never drives
    /// more than this).
    pub max_bulk_repetitions: u32,
    /// Maximum encoded response size; GETBULK responses are truncated to fit
    ///.
    pub max_response_bytes: usize,
    /// Clock seam (engine-time anchors for the v3 answer path).
    pub clock: Arc<dyn Clock>,
    /// Randomness seam (rule defaults; the v3 response salts).
    pub rng: Arc<dyn Rng>,
    /// UdpServer queue capacity (test seam).
    pub queue_capacity: usize,
    /// Optional v3 user + authoritative local engine. When present the
    /// responder answers SNMPv3 requests for `user` (including RFC 3414
    /// discovery REPORTs); v3 datagrams are dropped otherwise.
    #[cfg(feature = "v3")]
    pub v3: Option<V3ResponderCredentials>,
}

impl ResponderConfig {
    /// Creates an in-memory responder configuration bound to `host:port`.
    #[must_use]
    pub fn in_memory(host: impl Into<String>, port: u16, objects: Vec<ObjectInput>) -> Self {
        Self {
            host: host.into(),
            port,
            backend: ResponderBackend::InMemory(objects),
            ..Self::default()
        }
    }

    /// Creates a custom-source responder configuration bound to `host:port`.
    #[must_use]
    pub fn custom(host: impl Into<String>, port: u16, source: Arc<dyn ResponderSource>) -> Self {
        Self {
            host: host.into(),
            port,
            backend: ResponderBackend::Custom(source),
            ..Self::default()
        }
    }

    /// Restricts v1/v2c requests to `communities`.
    #[must_use]
    pub fn with_communities(mut self, communities: impl IntoIterator<Item = Vec<u8>>) -> Self {
        self.communities = Some(communities.into_iter().collect());
        self
    }

    /// Attaches a MIB bundle for symbolic `objects` / `set_object` resolution.
    #[cfg(feature = "mib")]
    #[must_use]
    pub fn with_bundle(mut self, bundle: MibBundle) -> Self {
        self.bundle = Some(bundle);
        self
    }

    /// Enables SNMPv3 USM answering with `user` and `local_engine`.
    #[cfg(feature = "v3")]
    #[must_use]
    pub fn with_v3(mut self, user: UsmUser, local_engine: UsmLocalEngine) -> Self {
        self.v3 = Some(V3ResponderCredentials { user, local_engine });
        self
    }

    /// Sets the GETBULK repetition cap.
    #[must_use]
    pub fn with_max_bulk_repetitions(mut self, max_bulk_repetitions: u32) -> Self {
        self.max_bulk_repetitions = max_bulk_repetitions;
        self
    }

    /// Sets the maximum encoded response size in bytes.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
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

    /// Sets the UDP receive queue capacity.
    #[must_use]
    pub fn with_queue_capacity(mut self, queue_capacity: usize) -> Self {
        self.queue_capacity = queue_capacity;
        self
    }
}

impl Default for ResponderConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 161,
            communities: None,
            backend: ResponderBackend::InMemory(Vec::new()),
            #[cfg(feature = "mib")]
            bundle: None,
            max_bulk_repetitions: DEFAULT_MAX_BULK_REPETITIONS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            clock: Arc::new(SystemClock),
            rng: Arc::new(SystemRng),
            queue_capacity: 1024,
            #[cfg(feature = "v3")]
            v3: None,
        }
    }
}

/// The outcome of processing one datagram.
enum DatagramOutcome {
    /// An encoded reply to send back.
    Respond(Vec<u8>),
    /// The datagram was dropped without a reply.
    Dropped,
}

/// v3 answer state: the configured user, a persistent [`UsmModel`] codec
/// (localized-key caches survive across datagrams), and the responder's own
/// authoritative engine.
#[cfg(feature = "v3")]
struct V3Responder {
    user: UsmUser,
    codec: UsmModel,
    local_engine: UsmLocalEngine,
    counters: UsmStatsCounters,
    anchor: Duration,
    clock: Arc<dyn Clock>,
}

#[cfg(feature = "v3")]
impl V3Responder {
    /// The monotonic-advanced authoritative engine state (handles boots rollover).
    fn effective_engine(&self) -> UsmLocalEngine {
        advance_local_engine(
            &self.local_engine,
            Some(self.anchor),
            self.clock.monotonic(),
        )
        .0
    }
}

/// Async read-only SNMP responder and simulator.
///
/// Binds over [`UdpServer`]; `serve` drives the receive loop with per-datagram
/// error isolation. Answers GET/GETNEXT (v1 and v2c/v3) and GETBULK (v2c/v3)
/// from the configured source, rejects SET with `notWritable` (v1: `readOnly`
/// — `notWritable` does not exist in RFC 1157), and answers SNMPv3 discovery
/// probes when a v3 user is configured.
pub struct SnmpResponder {
    server: Arc<UdpServer>,
    source: Arc<dyn ResponderSource>,
    in_memory: Option<Arc<InMemoryObjectSource>>,
    communities: Option<Vec<Vec<u8>>>,
    max_bulk_repetitions: u32,
    max_response_bytes: usize,
    #[cfg(feature = "v3")]
    v3: Option<V3Responder>,
    cancel: watch::Sender<bool>,
    _cancel_rx: watch::Receiver<bool>,
    local_addr: SocketAddr,
    /// Handler panics caught and isolated by the serve loop (§8 responder
    /// panic counter; the `responder: …` stderr branch).
    panic_count: AtomicU64,
    /// The most recent handler-panic payload texts, oldest first, bounded by
    /// `RECENT_PANICS_CAP` (see [`SnmpResponder::recent_panics`]).
    recent_panics: Mutex<VecDeque<String>>,
}

impl SnmpResponder {
    /// Binds the responder socket (port 0 = ephemeral) and validates the
    /// config.
    pub async fn bind(config: ResponderConfig) -> Result<Self, Error> {
        if config.max_response_bytes < 1 {
            return Err(Error::InvalidInput(
                "max_response_bytes must be at least 1".to_string(),
            ));
        }
        let server = Arc::new(
            UdpServer::bind_with(
                &config.host,
                config.port,
                config.queue_capacity,
                Arc::clone(&config.clock),
            )
            .await
            .map_err(Error::Transport)?,
        );
        let local_addr = server.local_addr();
        let (source, in_memory) = match config.backend {
            ResponderBackend::Custom(source) => (source, None),
            ResponderBackend::InMemory(objects) => {
                let in_memory = Arc::new(InMemoryObjectSource::new(
                    #[cfg(feature = "mib")]
                    config.bundle,
                    objects,
                )?);
                let source: Arc<dyn ResponderSource> = in_memory.clone();
                (source, Some(in_memory))
            }
        };
        #[cfg(feature = "v3")]
        let v3 = config.v3.map(|creds| {
            let codec = UsmModel::new(
                creds.user.clone(),
                Vec::new(),
                None,
                Arc::clone(&config.clock),
                Arc::clone(&config.rng),
            );
            let anchor = config.clock.monotonic();
            V3Responder {
                user: creds.user,
                codec,
                local_engine: creds.local_engine,
                counters: UsmStatsCounters::default(),
                anchor,
                clock: Arc::clone(&config.clock),
            }
        });
        let (cancel, cancel_rx) = watch::channel(false);
        Ok(Self {
            server,
            source,
            in_memory,
            communities: config
                .communities
                .as_ref()
                .map(|list| list.iter().filter(|c| !c.is_empty()).cloned().collect()),
            max_bulk_repetitions: config.max_bulk_repetitions,
            max_response_bytes: config.max_response_bytes,
            #[cfg(feature = "v3")]
            v3,
            cancel,
            _cancel_rx: cancel_rx,
            local_addr,
            panic_count: AtomicU64::new(0),
            recent_panics: Mutex::new(VecDeque::with_capacity(RECENT_PANICS_CAP)),
        })
    }

    /// The bound local address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The active lookup source.
    #[must_use]
    pub fn source(&self) -> &Arc<dyn ResponderSource> {
        &self.source
    }

    /// Whether the active source is the default in-memory source (the
    /// reference's `isinstance(responder.source, InMemoryObjectSource)`).
    #[must_use]
    pub fn is_in_memory(&self) -> bool {
        self.in_memory.is_some()
    }

    /// Number of handler panics caught and isolated by the serve loop (the
    /// `responder: …` stderr branch). No silent failure modes: a non-zero
    /// count means datagrams were dropped to a panic instead of answered —
    /// the mirror of the listener's `DropCounts` philosophy. Surfacing
    /// panics through a typed event channel is a post-1.0 candidate.
    #[must_use]
    pub fn panic_count(&self) -> u64 {
        self.panic_count.load(Ordering::Relaxed)
    }

    /// The payload texts of the most recent handler panics, oldest first,
    /// bounded by `RECENT_PANICS_CAP` (older entries are dropped). Each
    /// message corresponds to one [`SnmpResponder::panic_count`] increment —
    /// the raw `&str`/`String` the panicking handler panicked with (or a
    /// generic placeholder for non-string payloads). Returns a
    /// non-destructive snapshot (repeated calls return the same messages
    /// until newer panics push them out); intended for diagnostics: pairing
    /// the count with *what* panicked.
    #[must_use]
    pub fn recent_panics(&self) -> Vec<String> {
        self.recent_panics
            .lock_unpoisoned()
            .iter()
            .cloned()
            .collect()
    }

    /// Sets an object on the default in-memory source.
    pub fn set_object(&self, target: impl IntoTarget, value: ObjectValue) -> Result<Oid, Error> {
        self.require_in_memory()?.set_object(target, value)
    }

    /// Sets multiple objects on the default in-memory source
    ///.
    pub fn set_objects(&self, objects: Vec<ObjectInput>) -> Result<Vec<Oid>, Error> {
        self.require_in_memory()?.set_objects(objects)
    }

    /// Deletes an object from the default in-memory source.
    pub fn delete_object(&self, target: impl IntoTarget) -> Result<bool, Error> {
        self.require_in_memory()?.delete_object(target)
    }

    /// Clears all objects on the default in-memory source.
    pub fn clear_objects(&self) -> Result<(), Error> {
        self.require_in_memory()?.clear();
        Ok(())
    }

    /// The in-memory source handle;
    /// the reference raises `TypeError` here, mapped to `InvalidInput`.
    fn require_in_memory(&self) -> Result<&Arc<InMemoryObjectSource>, Error> {
        self.in_memory.as_ref().ok_or_else(|| {
            Error::InvalidInput("Responder is not using an InMemoryObjectSource".to_string())
        })
    }

    /// Serves up to `count` requests, or runs until the responder is closed
    /// (dropped or [`SnmpResponder::close`]) when `count` is 0
    ///.
    ///
    /// The reference rejects a negative `count`; `usize` makes that
    /// unrepresentable. Returns the number of handled requests.
    ///
    /// A panic inside a per-datagram handler is caught, logged to stderr
    /// (`responder: …`), counted by [`SnmpResponder::panic_count`], and drained
    /// to [`SnmpResponder::recent_panics`], then the loop continues — the
    /// responder has no event channel to surface into by design (`serve` is
    /// the only consumer, unlike the listener's `recv`); surfacing panics
    /// through a typed channel is a post-1.0 candidate.
    pub async fn serve(&self, count: usize) -> Result<usize, Error> {
        let mut handled = 0usize;
        let mut cancel_rx = self.cancel.subscribe();
        while count == 0 || handled < count {
            if *cancel_rx.borrow() {
                break;
            }
            tokio::select! {
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        break;
                    }
                }
                datagram = self.server.receive() => {
                    let Some(datagram) = datagram else { break; };
                    let (outcome, panic_text) =
                        run_isolated_with_panic("responder", || Ok(self.handle_datagram(&datagram)));
                    match outcome {
                        Ok(DatagramOutcome::Respond(bytes)) => {
                            match self.server.sendto(&bytes, datagram.source_address).await {
                                Ok(()) => handled += 1,
                                Err(err) => {
                                    crate::log::warn!(
                                        "responder: dropping reply to {} after sendto failure: {}",
                                        datagram.source_address,
                                        err
                                    );
                                }
                            }
                        }
                        Ok(DatagramOutcome::Dropped) => {}
                        Err(error) => {
                            // A handler panic is isolated per datagram; the
                            // loop stays up for the next request (Phase 5
                            // pattern). There is no event channel to surface
                            // into — the responder's `serve` has no `recv`
                            // counterpart — so the panic is logged, counted,
                            // drained to `recent_panics`, and the loop
                            // continues.
                            self.panic_count.fetch_add(1, Ordering::Relaxed);
                            if let Some(text) = panic_text {
                                let mut recent = self.recent_panics.lock().unwrap_or_else(
                                    |poisoned| poisoned.into_inner(),
                                );
                                if recent.len() >= RECENT_PANICS_CAP {
                                    recent.pop_front();
                                }
                                recent.push_back(text);
                            }
                            crate::log::warn!("responder: {error}");
                        }
                    }
                }
            }
        }
        Ok(handled)
    }

    /// Serves requests until the responder is closed.
    pub async fn serve_forever(&self) -> Result<usize, Error> {
        self.serve(0).await
    }

    /// Signals the serve loop to stop.
    pub fn close(&self) {
        let _ = self.cancel.send(true);
    }

    // ── per-datagram dispatch ──────────────────────────────────────────────

    /// Dispatches one datagram by message version. All work is synchronous;
    /// the reply bytes are sent by the serve loop.
    fn handle_datagram(&self, datagram: &ReceivedDatagram) -> DatagramOutcome {
        match peek_message_version(&datagram.data) {
            #[cfg(feature = "v3")]
            Ok(3) => self.handle_v3(datagram),
            Ok(version) if version == 0 || version == 1 => self.handle_community(datagram),
            _ => DatagramOutcome::Dropped,
        }
    }

    /// The v1/v2c path: decode, community filter, answer,
    /// encode. Every failure is a per-datagram drop.
    fn handle_community(&self, datagram: &ReceivedDatagram) -> DatagramOutcome {
        let (version, community, request_pdu) = match decode_message_ref(&datagram.data) {
            Ok(parts) => parts,
            Err(_) => return DatagramOutcome::Dropped,
        };
        if !community_allowed(&self.communities, community) {
            return DatagramOutcome::Dropped;
        }
        let v1 = version == SnmpVersion::V1;
        let response_pdu = match self.build_response_pdu(&request_pdu, v1, self.max_response_bytes)
        {
            Some(pdu) => pdu,
            None => return DatagramOutcome::Dropped,
        };
        let encoded = match self.encode_response(
            request_pdu.kind(),
            response_pdu,
            self.max_response_bytes,
            |pdu| encode_message_parts(version, community, pdu).map_err(Error::Protocol),
        ) {
            Ok(bytes) => bytes,
            Err(_) => return DatagramOutcome::Dropped,
        };
        DatagramOutcome::Respond(encoded)
    }

    /// The v3 path: discovery probes get a REPORT advertising the local
    /// engine; requests are auth-verified, priv-decrypted, window-checked,
    /// answered, and re-stamped under the local engine's authority.
    #[cfg(feature = "v3")]
    fn handle_v3(&self, datagram: &ReceivedDatagram) -> DatagramOutcome {
        let Some(v3) = &self.v3 else {
            return DatagramOutcome::Dropped;
        };
        let decoded = match V3DecodedDatagram::decode(&datagram.data) {
            Ok(decoded) => decoded,
            Err(_) => return DatagramOutcome::Dropped,
        };
        let effective_engine = v3.effective_engine();
        let engine_time = effective_engine.engine_time;
        if is_discovery_probe(&decoded) {
            let count = v3.counters.next_unknown_engine_ids();
            return match encode_discovery_report_with_count(
                &decoded,
                &effective_engine,
                Some(engine_time),
                count,
            ) {
                Ok(report) => DatagramOutcome::Respond(report),
                Err(_) => DatagramOutcome::Dropped,
            };
        }
        if decoded.view.usm_params.engine_id != effective_engine.engine_id {
            if decoded.view.msg_flags & MSG_FLAG_REPORTABLE != 0 {
                let count = v3.counters.next_unknown_engine_ids();
                let (ctx_eid, ctx_name, req_id) = decode_scoped_pdu(&decoded.view.msg_data_bytes)
                    .map(|(e, c, p)| (e, c, p.request_id()))
                    .unwrap_or_else(|_| (Vec::new(), Vec::new(), 0));
                return match encode_unknown_engine_id_report(
                    &decoded.view,
                    &ctx_eid,
                    &ctx_name,
                    req_id,
                    &effective_engine,
                    Some(engine_time),
                    count,
                ) {
                    Ok(report) => DatagramOutcome::Respond(report),
                    Err(_) => DatagramOutcome::Dropped,
                };
            }
            return DatagramOutcome::Dropped;
        }
        let Some(msg_data) = (match decode_v3_auth_priv(&decoded, &v3.user, &v3.codec) {
            Ok(result) => result,
            Err(_) => return DatagramOutcome::Dropped,
        }) else {
            return DatagramOutcome::Dropped;
        };
        let (context_engine_id, context_name, pdu) = match decode_scoped_pdu(&msg_data) {
            Ok(fields) => fields,
            Err(_) => return DatagramOutcome::Dropped,
        };
        // RFC 3414 §3.2 step 8: an authenticated request outside the local
        // engine's time window is unconditionally rejected; only reportable
        // messages receive a usmStatsNotInTimeWindows REPORT (at authNoPriv).
        if auth_enabled(v3.user.auth_protocol())
            && !in_time_window(&decoded.view, &effective_engine, engine_time)
        {
            if decoded.view.msg_flags & MSG_FLAG_REPORTABLE != 0 {
                let count = v3.counters.next_not_in_time_windows();
                return match encode_not_in_time_windows_report(
                    &V3ResponseContext {
                        view: &decoded.view,
                        context_engine_id: &context_engine_id,
                        context_name: &context_name,
                    },
                    pdu.request_id(),
                    &v3.user,
                    &effective_engine,
                    &v3.codec,
                    Some(engine_time),
                    count,
                ) {
                    Ok(report) => DatagramOutcome::Respond(report),
                    Err(_) => DatagramOutcome::Dropped,
                };
            }
            return DatagramOutcome::Dropped;
        }
        let effective_max_bytes = usize::try_from(decoded.view.msg_max_size)
            .map(|peer_max| self.max_response_bytes.min(peer_max))
            .unwrap_or(self.max_response_bytes);
        let response_pdu = match self.build_response_pdu(&pdu, false, effective_max_bytes) {
            Some(pdu) => pdu,
            None => return DatagramOutcome::Dropped,
        };
        let encoded = self.encode_response(pdu.kind(), response_pdu, effective_max_bytes, |pdu| {
            encode_v3_response(
                &V3ResponseContext {
                    view: &decoded.view,
                    context_engine_id: &context_engine_id,
                    context_name: &context_name,
                },
                pdu,
                &v3.user,
                &effective_engine,
                &v3.codec,
                Some(engine_time),
            )
        });
        match encoded {
            Ok(bytes) => DatagramOutcome::Respond(bytes),
            Err(_) => DatagramOutcome::Dropped,
        }
    }

    // ── PDU answering (shared by v1/v2c/v3) ────────────────────────────────

    /// Builds the RESPONSE PDU for a request, or `None` for PDU kinds the
    /// responder does not answer. `v1` selects RFC 1157
    /// semantics: `noSuchName` instead of v2 exception values, `readOnly`
    /// instead of `notWritable`.
    fn build_response_pdu(&self, request_pdu: &Pdu, v1: bool, max_bytes: usize) -> Option<Pdu> {
        let req_varbinds = request_pdu.varbinds();
        let (varbinds, error_status, error_index) = match request_pdu.kind() {
            PduKind::GetRequest => {
                if v1 {
                    v1_get_varbinds(self.source.as_ref(), req_varbinds)
                } else {
                    let varbinds = req_varbinds
                        .iter()
                        .map(|varbind| {
                            let value = self.lookup_get_value(&varbind.oid);
                            VarBind::new(varbind.oid.clone(), value)
                        })
                        .collect();
                    (varbinds, 0, 0)
                }
            }
            PduKind::GetNextRequest => {
                if v1 {
                    v1_get_next_varbinds(self.source.as_ref(), req_varbinds)
                } else {
                    let varbinds = req_varbinds
                        .iter()
                        .map(|varbind| self.lookup_next_varbind(&varbind.oid))
                        .collect();
                    (varbinds, 0, 0)
                }
            }
            PduKind::GetBulkRequest => {
                // GETBULK is a v2c/v3-only PDU (tag 0xA5 does not exist in
                // RFC 1157). The codec decodes a hand-crafted v1 message
                // carrying this tag; answering it would produce a
                // protocol-invalid v1 response (v2-only exception values),
                // so the datagram is dropped like the reference drops
                // protocol-invalid v1 at the boundary.
                if v1 {
                    return None;
                }
                let varbinds = self.build_bulk_varbinds(
                    req_varbinds,
                    request_pdu.non_repeaters(),
                    request_pdu.max_repetitions(),
                    max_bytes,
                );
                (varbinds, 0, 0)
            }
            PduKind::SetRequest => {
                let error_index = if req_varbinds.is_empty() { 0 } else { 1 };
                let status = if v1 {
                    // RFC 1157 has no notWritable (17); readOnly (4) is the
                    // v1 read-only rejection (§8).
                    ErrorStatus::ReadOnly.as_raw()
                } else {
                    ErrorStatus::NotWritable.as_raw()
                };
                (req_varbinds.to_vec(), status, error_index)
            }
            _ => return None,
        };
        Some(Pdu::response(
            request_pdu.request_id(),
            error_status,
            error_index,
            varbinds,
        ))
    }

    /// RFC 3416 §4.2.1 exact lookup distinguishing `noSuchInstance` vs `noSuchObject`.
    fn lookup_get_value(&self, oid: &Oid) -> SnmpValue {
        if let Some(value) = self.source.lookup_exact(oid) {
            return value;
        }
        if let Some((next_oid, _)) = self.source.lookup_next(oid)
            && next_oid.starts_with(oid)
        {
            return SnmpValue::NoSuchInstance;
        }
        if oid.arcs().len() > 2 {
            let parent = Oid::from_arcs_unchecked(&oid.arcs()[..oid.arcs().len() - 1]);
            if let Some((next_oid, _)) = self.source.lookup_next(&parent)
                && next_oid.starts_with(&parent)
            {
                return SnmpValue::NoSuchInstance;
            }
        }
        SnmpValue::NoSuchObject
    }

    /// One GETNEXT answer: the successor pair, or
    /// `endOfMibView` at the requested OID.
    fn lookup_next_varbind(&self, oid: &Oid) -> VarBind {
        match self.source.lookup_next(oid) {
            Some((next_oid, value)) => VarBind::new(next_oid, value),
            None => VarBind::new(oid.clone(), SnmpValue::EndOfMibView),
        }
    }

    /// GETBULK repetition expansion, verbatim: the
    /// non-repeaters are answered once; each repeater column advances until it
    /// exhausts (`endOfMibView` is emitted exactly once per frozen column);
    /// total repetition work is clamped to the configured cap.
    fn build_bulk_varbinds(
        &self,
        request_varbinds: &[VarBind],
        non_repeaters: u32,
        max_repetitions: u32,
        max_bytes: usize,
    ) -> Vec<VarBind> {
        let max_repetitions = max_repetitions.min(self.max_bulk_repetitions);
        let split = (non_repeaters as usize).min(request_varbinds.len());
        // Bound total varbinds and estimated BER bytes so a single GETBULK with
        // many repeaters and large max_repetitions cannot allocate hundreds of MB.
        // Every BER VarBind requires at least ~8 bytes on the wire.
        let max_total_varbinds = (max_bytes / 8).max(1);
        let soft_byte_budget = max_bytes.saturating_add(max_bytes / 4);
        let mut estimated_bytes = 64usize;

        let mut response_varbinds: Vec<VarBind> = Vec::with_capacity(split.min(max_total_varbinds));
        for req_vb in &request_varbinds[..split] {
            if response_varbinds.len() >= max_total_varbinds || estimated_bytes > soft_byte_budget {
                break;
            }
            let vb = self.lookup_next_varbind(&req_vb.oid);
            estimated_bytes = estimated_bytes.saturating_add(estimate_varbind_ber_len(&vb));
            response_varbinds.push(vb);
        }

        let repeaters = &request_varbinds[split..];
        let reps = max_repetitions as usize;
        let remaining_budget = max_total_varbinds.saturating_sub(response_varbinds.len());
        if repeaters.is_empty()
            || reps == 0
            || remaining_budget == 0
            || estimated_bytes > soft_byte_budget
        {
            return response_varbinds;
        }

        let active_repeaters = &repeaters[..repeaters.len().min(remaining_budget)];
        let effective_reps = reps.min(remaining_budget.div_ceil(active_repeaters.len()));

        // Fast path for single-repeater GETBULK (dominant `bulkwalk` case):
        // move `(oid, val)` directly into `response_varbinds` with zero clones.
        if active_repeaters.len() == 1 {
            let start_oid = &active_repeaters[0].oid;
            let mut col = Vec::with_capacity(effective_reps.min(64));
            self.source
                .lookup_next_many(start_oid, effective_reps, &mut col);
            let col_len = col.len();
            let planned = effective_reps.min(col_len + 1).min(remaining_budget);
            response_varbinds.reserve(planned);
            let mut exhausted_by_budget = false;
            for (oid, val) in col {
                if response_varbinds.len() >= max_total_varbinds
                    || estimated_bytes > soft_byte_budget
                {
                    exhausted_by_budget = true;
                    break;
                }
                let vb = VarBind::new(oid, val);
                estimated_bytes = estimated_bytes.saturating_add(estimate_varbind_ber_len(&vb));
                response_varbinds.push(vb);
            }
            if !exhausted_by_budget
                && col_len < effective_reps
                && response_varbinds.len() < max_total_varbinds
                && estimated_bytes <= soft_byte_budget
            {
                let end_oid = response_varbinds
                    .last()
                    .filter(|_| col_len > 0)
                    .map(|vb| vb.oid.clone())
                    .unwrap_or_else(|| start_oid.clone());
                response_varbinds.push(VarBind::new(end_oid, SnmpValue::EndOfMibView));
            }
            return response_varbinds;
        }

        // Multi-repeater GETBULK: fetch up to `effective_reps` entries per column
        // in one source call, then move items out in repetition-major order per
        // RFC 3416 §4.2.3 without cloning `(oid, val)`.
        type BulkColumn = (std::vec::IntoIter<(Oid, SnmpValue)>, Option<Oid>);
        let mut columns: Vec<BulkColumn> = Vec::with_capacity(active_repeaters.len());
        let mut max_found = 0usize;
        for req_vb in active_repeaters {
            let mut col = Vec::with_capacity(effective_reps.min(64));
            self.source
                .lookup_next_many(&req_vb.oid, effective_reps, &mut col);
            max_found = max_found.max(col.len());
            let end_oid = if col.len() < effective_reps {
                Some(
                    col.last()
                        .map(|(oid, _)| oid.clone())
                        .unwrap_or_else(|| req_vb.oid.clone()),
                )
            } else {
                None
            };
            columns.push((col.into_iter(), end_oid));
        }
        let rows = effective_reps.min(max_found + 1);
        let planned = rows
            .saturating_mul(active_repeaters.len())
            .min(remaining_budget);
        response_varbinds.reserve(planned);
        'rows: for _ in 0..rows {
            for (col_idx, (iter, end_oid)) in columns.iter_mut().enumerate() {
                if response_varbinds.len() >= max_total_varbinds
                    || estimated_bytes > soft_byte_budget
                {
                    break 'rows;
                }
                let vb = if let Some((oid, val)) = iter.next() {
                    VarBind::new(oid, val)
                } else {
                    let oid = end_oid
                        .clone()
                        .unwrap_or_else(|| active_repeaters[col_idx].oid.clone());
                    VarBind::new(oid, SnmpValue::EndOfMibView)
                };
                estimated_bytes = estimated_bytes.saturating_add(estimate_varbind_ber_len(&vb));
                response_varbinds.push(vb);
            }
        }
        response_varbinds
    }

    /// Encodes the response, truncating a GETBULK response to
    // `max_response_bytes` by halving trailing varbinds (server.py:187–205;
    /// RFC 3416 §4.2.3 — never a tooBig error). An unencodable value drops
    /// the response.
    fn encode_response(
        &self,
        request_kind: PduKind,
        response: Pdu,
        max_bytes: usize,
        encode: impl Fn(&Pdu) -> Result<Vec<u8>, Error>,
    ) -> Result<Vec<u8>, Error> {
        let encoded = encode(&response)?;
        if encoded.len() <= max_bytes {
            return Ok(encoded);
        }
        if request_kind != PduKind::GetBulkRequest {
            let too_big = Pdu::response(
                response.request_id(),
                ErrorStatus::TooBig.as_raw(),
                0,
                Vec::new(),
            );
            let too_big_encoded = encode(&too_big)?;
            if too_big_encoded.len() <= max_bytes {
                return Ok(too_big_encoded);
            }
            return Err(Error::Protocol(crate::error::ProtocolError::new(
                "tooBig response exceeds max_response_bytes",
            )));
        }
        let mut pdu = response;
        loop {
            if pdu.varbinds().is_empty() {
                // An empty PDU is the smallest valid truncation; still verify
                // it fits within `max_bytes`.
                let empty_encoded = encode(&pdu)?;
                if empty_encoded.len() <= max_bytes {
                    return Ok(empty_encoded);
                }
                return Err(Error::Protocol(crate::error::ProtocolError::new(
                    "empty GETBULK response exceeds max_response_bytes",
                )));
            }
            let keep = pdu.varbinds().len() / 2;
            pdu.varbinds_mut().truncate(keep);
            let encoded = encode(&pdu)?;
            if encoded.len() <= max_bytes {
                return Ok(encoded);
            }
        }
    }
}

fn estimate_varbind_ber_len(vb: &VarBind) -> usize {
    let oid_len = vb.oid.arcs().len().saturating_add(3);
    let val_len = match &vb.value {
        SnmpValue::OctetString(b) | SnmpValue::Opaque(b) => b.len().saturating_add(4),
        SnmpValue::ObjectIdentifier(o) => o.arcs().len().saturating_add(3),
        SnmpValue::Null
        | SnmpValue::NoSuchObject
        | SnmpValue::NoSuchInstance
        | SnmpValue::EndOfMibView => 2,
        SnmpValue::IpAddress(_) => 6,
        SnmpValue::Integer(_)
        | SnmpValue::Counter32(_)
        | SnmpValue::Gauge32(_)
        | SnmpValue::TimeTicks(_) => 6,
        SnmpValue::Counter64(_) => 10,
    };
    4usize.saturating_add(oid_len).saturating_add(val_len)
}

impl Drop for SnmpResponder {
    fn drop(&mut self) {
        // Wake any pending serve loop so it exits.
        let _ = self.cancel.send(true);
    }
}

/// Whether a request's authoritative engine state is inside the local
/// engine's RFC 3414 §3.2 step-8 time window: same boots, and the
/// msgAuthoritativeEngineTime within ±150 s of the local snmpEngineTime.
#[cfg(feature = "v3")]
fn in_time_window(view: &V3Message, local_engine: &UsmLocalEngine, local_time: u32) -> bool {
    let Ok(boots) = u32::try_from(view.usm_params.engine_boots) else {
        return false;
    };
    let Ok(time) = u32::try_from(view.usm_params.engine_time) else {
        return false;
    };
    if local_engine.engine_boots >= 2_147_483_647 || boots >= 2_147_483_647 {
        return false;
    }
    boots == local_engine.engine_boots && time.abs_diff(local_time) <= TIME_WINDOW_SECONDS
}

fn v1_lookup_varbinds(
    request_varbinds: &[VarBind],
    lookup: impl Fn(&Oid) -> Option<(Oid, SnmpValue)>,
) -> (Vec<VarBind>, i32, i32) {
    let mut varbinds = Vec::with_capacity(request_varbinds.len());
    for (index, varbind) in request_varbinds.iter().enumerate() {
        match lookup(&varbind.oid) {
            Some((oid, value)) => varbinds.push(VarBind::new(oid, value)),
            None => {
                return (
                    request_varbinds.to_vec(),
                    ErrorStatus::NoSuchName.as_raw(),
                    index as i32 + 1,
                );
            }
        }
    }
    (varbinds, 0, 0)
}

/// v1 GET answering (RFC 1157 §4.1.1): every varbind is looked up exactly;
/// the first missing one yields a `noSuchName` error echoing the request
/// varbinds (v2-only exception values do not exist in v1).
fn v1_get_varbinds(
    source: &dyn ResponderSource,
    request_varbinds: &[VarBind],
) -> (Vec<VarBind>, i32, i32) {
    v1_lookup_varbinds(request_varbinds, |oid| {
        source.lookup_exact(oid).map(|value| (oid.clone(), value))
    })
}

/// v1 GETNEXT answering (RFC 1157 §4.2.2): a missing successor is a
/// `noSuchName` error — the clean end signal for the v1 manager's walk.
fn v1_get_next_varbinds(
    source: &dyn ResponderSource,
    request_varbinds: &[VarBind],
) -> (Vec<VarBind>, i32, i32) {
    v1_lookup_varbinds(request_varbinds, |oid| source.lookup_next(oid))
}

#[cfg(test)]
mod tests;
