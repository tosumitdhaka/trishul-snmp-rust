//! Unified v1/v2c and v3 notification listener with drop accounting.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::codec::message::{SnmpMessage, decode_message, encode_message};
use crate::codec::pdu::{Pdu, PduKind};
#[cfg(feature = "v3")]
use crate::codec::v3::MSG_FLAG_REPORTABLE;
use crate::error::{Error, ProtocolError, TransportError};
#[cfg(feature = "mib")]
use crate::mib::MibBundle;
#[cfg(feature = "v3")]
use crate::notify::event::notification_event_from_v3_envelope;
use crate::notify::event::{NotificationEvent, notification_event_from_message};
use crate::notify::replay::DropReason;
#[cfg(feature = "v3")]
use crate::notify::replay::{V3ReplayGuard, drop_reason_from_verdict};
#[cfg(feature = "v3")]
use crate::notify::v3_path::{
    classify_v3_unmatched, decode_v3_notification_message, encode_inform_response,
};
#[cfg(feature = "v3")]
use crate::security::usm::engine::advance_local_engine;
#[cfg(feature = "v3")]
use crate::security::usm::kdf::auth_enabled;
#[cfg(feature = "v3")]
use crate::security::usm::{UsmLocalEngine, UsmModel, UsmUser};
#[cfg(feature = "v3")]
use crate::server_support::v3::{
    UsmStatsCounters, V3DecodedDatagram, V3ResponseContext, encode_discovery_report_with_count,
    encode_not_in_time_windows_report, encode_unknown_engine_id_report, is_discovery_probe,
};
use crate::server_support::{community_allowed, peek_message_version, run_isolated};
#[cfg(feature = "v3")]
use crate::time::SystemRng;
use crate::time::{Clock, SystemClock};
use crate::transport::udp::{ReceivedDatagram, UdpServer};

const EVENT_CHANNEL_CAPACITY: usize = 64;
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(5);
const SNMP_V1_VERSION: i64 = 0;
const SNMP_V2C_VERSION: i64 = 1;
#[cfg(feature = "v3")]
const MAX_ENGINE_TIME: u32 = (1 << 31) - 1;

/// Authentication mode for [`NotificationListener`].
#[derive(Clone)]
pub enum ListenerAuth {
    /// v1/v2c community allow-list (`None` allows any community; `Some(vec![])` is rejected).
    V2c { communities: Option<Vec<Vec<u8>>> },
    /// SNMPv3 USM authentication/privacy.
    #[cfg(feature = "v3")]
    V3 {
        user: UsmUser,
        local_engine: UsmLocalEngine,
    },
}

/// Configuration for [`NotificationListener`].
#[derive(Clone)]
pub struct ListenerConfig {
    /// Bind host (default `0.0.0.0`).
    pub host: String,
    /// Bind port (`0` = ephemeral; default `162`).
    pub port: u16,
    /// Authentication mode (`V2c` or `V3`).
    pub auth: ListenerAuth,
    /// Optional MIB bundle enriching events with symbolic names and member bindings.
    #[cfg(feature = "mib")]
    pub bundle: Option<MibBundle>,
    /// Clock seam for replay windows and the rate-limited drop log.
    pub clock: Arc<dyn Clock>,
    /// `UdpServer` queue capacity.
    pub queue_capacity: usize,
}

impl ListenerConfig {
    /// Creates a v1/v2c listener configuration allowing any community.
    #[must_use]
    pub fn v2c(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            auth: ListenerAuth::V2c { communities: None },
            #[cfg(feature = "mib")]
            bundle: None,
            clock: Arc::new(SystemClock),
            queue_capacity: 1024,
        }
    }

    /// Creates an SNMPv3 listener configuration.
    #[cfg(feature = "v3")]
    #[must_use]
    pub fn v3(
        host: impl Into<String>,
        port: u16,
        user: UsmUser,
        local_engine: UsmLocalEngine,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            auth: ListenerAuth::V3 { user, local_engine },
            #[cfg(feature = "mib")]
            bundle: None,
            clock: Arc::new(SystemClock),
            queue_capacity: 1024,
        }
    }

    /// Sets the v1/v2c community allow-list (ignored for v3).
    #[must_use]
    pub fn with_communities(mut self, communities: Vec<Vec<u8>>) -> Self {
        #[allow(irrefutable_let_patterns)]
        if let ListenerAuth::V2c {
            communities: ref mut list,
        } = self.auth
        {
            *list = Some(communities);
        }
        self
    }

    /// Attaches a MIB bundle for event enrichment.
    #[cfg(feature = "mib")]
    #[must_use]
    pub fn with_bundle(mut self, bundle: MibBundle) -> Self {
        self.bundle = Some(bundle);
        self
    }

    /// Sets the clock seam.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the UDP server queue capacity.
    #[must_use]
    pub fn with_queue_capacity(mut self, queue_capacity: usize) -> Self {
        self.queue_capacity = queue_capacity;
        self
    }
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self::v2c("0.0.0.0", 162)
    }
}

/// Per-reason drop counters, lock-free behind atomics.
#[derive(Debug, Default)]
pub struct DropCounts {
    total: AtomicU64,
    per_reason: [AtomicU64; 9],
}

const ALL_DROP_REASONS: [DropReason; 9] = [
    DropReason::UndecodableBer,
    DropReason::WrongCommunity,
    DropReason::UnsupportedVersion,
    DropReason::WrongUser,
    DropReason::NotNotification,
    DropReason::AuthenticationFailed,
    DropReason::EngineBootsReplay,
    DropReason::OutsideTimeWindow,
    DropReason::DuplicateSalt,
];

impl DropCounts {
    fn record(&self, reason: DropReason) {
        self.total.fetch_add(1, Ordering::Relaxed);
        self.per_reason[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Total number of datagrams dropped since the listener was created.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// The drop count for one reason.
    #[must_use]
    pub fn get(&self, reason: DropReason) -> u64 {
        self.per_reason[reason as usize].load(Ordering::Relaxed)
    }

    /// Per-reason drop counts for every reason.
    pub fn iter(&self) -> impl Iterator<Item = (DropReason, u64)> + '_ {
        ALL_DROP_REASONS
            .into_iter()
            .map(|reason| (reason, self.get(reason)))
    }
}

struct DropTracker {
    counts: DropCounts,
    last_log: Mutex<std::collections::HashMap<DropReason, Duration>>,
    clock: Arc<dyn Clock>,
}

impl DropTracker {
    fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            counts: DropCounts::default(),
            last_log: Mutex::new(std::collections::HashMap::new()),
            clock,
        }
    }

    fn record(&self, reason: DropReason, source_address: SocketAddr, data: &[u8]) {
        self.counts.record(reason);
        let now = self.clock.monotonic();
        let should_log = {
            let mut last = self
                .last_log
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if last
                .get(&reason)
                .is_none_or(|last| now.saturating_sub(*last) >= DROP_LOG_INTERVAL)
            {
                last.insert(reason, now);
                true
            } else {
                false
            }
        };
        if should_log {
            let prefix = &data[..data.len().min(8)];
            crate::log::warn!("{}", format_drop_message(reason, source_address, prefix));
        }
    }
}

fn format_drop_message(reason: DropReason, source_address: SocketAddr, prefix: &[u8]) -> String {
    let hex = prefix
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!(
        "Dropping SNMP notification from {source_address}: reason={reason}, data_prefix=0x{hex}"
    )
}

struct ListenerHandle {
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Result<NotificationEvent, Error>>>>,
    tracker: Arc<DropTracker>,
    cancel: watch::Sender<bool>,
    local_addr: SocketAddr,
}

type RecvFuture =
    Pin<Box<dyn Future<Output = Option<Result<NotificationEvent, Error>>> + Send + 'static>>;

impl ListenerHandle {
    fn recv(&self) -> RecvFuture {
        let rx = Arc::clone(&self.rx);
        Box::pin(async move { rx.lock().await.recv().await })
    }

    #[must_use]
    fn drop_counts(&self) -> &DropCounts {
        &self.tracker.counts
    }

    #[must_use]
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        let _ = self.cancel.send(true);
    }
}

/// Unified SNMP trap and inform listener (v1/v2c and v3).
pub struct NotificationListener {
    handle: ListenerHandle,
}

impl NotificationListener {
    /// Binds a notification listener from [`ListenerConfig`].
    pub async fn bind(config: ListenerConfig) -> Result<Self, Error> {
        if let ListenerAuth::V2c {
            communities: Some(ref list),
        } = config.auth
            && list.is_empty()
        {
            return Err(Error::InvalidInput(
                "communities allow-list cannot be empty (use None to allow all)".to_string(),
            ));
        }
        Ok(Self {
            handle: ListenerHandle::bind_inner(config).await?,
        })
    }

    /// Binds a v1/v2c listener accepting any community.
    pub async fn bind_v2c(host: impl Into<String>, port: u16) -> Result<Self, Error> {
        Self::bind(ListenerConfig::v2c(host, port)).await
    }

    /// Binds an SNMPv3 listener for `user` and `local_engine`.
    #[cfg(feature = "v3")]
    pub async fn bind_v3(
        host: impl Into<String>,
        port: u16,
        user: UsmUser,
        local_engine: UsmLocalEngine,
    ) -> Result<Self, Error> {
        Self::bind(ListenerConfig::v3(host, port, user, local_engine)).await
    }

    /// Waits for the next matching trap or inform event; `None` once closed.
    pub fn recv(&self) -> RecvFuture {
        self.handle.recv()
    }

    /// The per-reason drop counters.
    #[must_use]
    pub fn drop_counts(&self) -> &DropCounts {
        self.handle.drop_counts()
    }

    /// The bound local address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.handle.local_addr()
    }

    /// Signals the listener to stop and drops it.
    pub async fn close(self) {
        let _ = self.handle.cancel.send(true);
    }
}

impl ListenerHandle {
    async fn bind_inner(config: ListenerConfig) -> Result<Self, Error> {
        #[cfg(feature = "mib")]
        let bundle = config.bundle;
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
        let tracker = Arc::new(DropTracker::new(Arc::clone(&config.clock)));
        let (tx, rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        let (cancel_tx, cancel_rx) = watch::channel(false);

        match config.auth {
            ListenerAuth::V2c { communities } => {
                tokio::spawn(v2c_receive_loop(
                    Arc::clone(&server),
                    communities,
                    #[cfg(feature = "mib")]
                    bundle,
                    Arc::clone(&tracker),
                    tx,
                    cancel_rx,
                ));
            }
            #[cfg(feature = "v3")]
            ListenerAuth::V3 { user, local_engine } => {
                let anchor = config.clock.monotonic();
                let codec = UsmModel::new(
                    user.clone(),
                    Vec::new(),
                    Some(local_engine.clone()),
                    Arc::clone(&config.clock),
                    Arc::new(SystemRng),
                );
                let guard = V3ReplayGuard::new(Arc::clone(&config.clock));
                let ctx = V3LoopContext {
                    user,
                    local_engine,
                    codec,
                    guard,
                    counters: UsmStatsCounters::default(),
                    anchor,
                    clock: Arc::clone(&config.clock),
                    #[cfg(feature = "mib")]
                    bundle,
                    tracker: Arc::clone(&tracker),
                };
                tokio::spawn(v3_receive_loop(Arc::clone(&server), ctx, tx, cancel_rx));
            }
        }

        Ok(Self {
            rx,
            tracker,
            cancel: cancel_tx,
            local_addr,
        })
    }
}

enum V2cOutcome {
    Event {
        reply: Option<Vec<u8>>,
        event: Box<NotificationEvent>,
    },
    Dropped,
}

#[cfg(feature = "v3")]
enum V3Outcome {
    Event {
        reply: Option<Vec<u8>>,
        event: Box<NotificationEvent>,
    },
    Reply {
        reply: Vec<u8>,
    },
    Dropped,
}

#[derive(Debug, PartialEq, Eq)]
enum Dispatch {
    Continue,
    ErrSent,
    ChannelClosed,
}

async fn send_or_cancel(
    tx: &mpsc::Sender<Result<NotificationEvent, Error>>,
    item: Result<NotificationEvent, Error>,
    cancel: &mut watch::Receiver<bool>,
) -> bool {
    if *cancel.borrow() {
        return false;
    }
    tokio::select! {
        changed = cancel.changed() => {
            let _ = changed;
            false
        }
        res = tx.send(item) => res.is_ok(),
    }
}

async fn dispatch_reply<F, Fut>(
    send: F,
    tx: &mpsc::Sender<Result<NotificationEvent, Error>>,
    cancel: &mut watch::Receiver<bool>,
) -> Dispatch
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), TransportError>>,
{
    if *cancel.borrow() {
        return Dispatch::ChannelClosed;
    }
    let send_res = tokio::select! {
        changed = cancel.changed() => {
            let _ = changed;
            return Dispatch::ChannelClosed;
        }
        res = send() => res,
    };
    match send_res {
        Ok(()) => Dispatch::Continue,
        Err(error) => {
            if send_or_cancel(tx, Err(Error::Transport(error)), cancel).await {
                Dispatch::ErrSent
            } else {
                Dispatch::ChannelClosed
            }
        }
    }
}

async fn v2c_receive_loop(
    server: Arc<UdpServer>,
    communities: Option<Vec<Vec<u8>>>,
    #[cfg(feature = "mib")] bundle: Option<MibBundle>,
    tracker: Arc<DropTracker>,
    tx: mpsc::Sender<Result<NotificationEvent, Error>>,
    mut cancel: watch::Receiver<bool>,
) {
    loop {
        if *cancel.borrow() {
            break;
        }
        tokio::select! {
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    break;
                }
            }
            datagram = server.receive() => {
                let Some(datagram) = datagram else { break; };
                let outcome = run_isolated("listener", || {
                    handle_v2c_datagram(
                        &datagram,
                        &communities,
                        &tracker,
                        #[cfg(feature = "mib")]
                        bundle.as_ref(),
                    )
                });
                match outcome {
                    Ok(V2cOutcome::Event { reply, event }) => {
                        if let Some(reply) = reply {
                            match dispatch_reply(
                                || server.sendto(&reply, datagram.source_address),
                                &tx,
                                &mut cancel,
                            ).await
                            {
                                Dispatch::Continue => {}
                                Dispatch::ErrSent => continue,
                                Dispatch::ChannelClosed => break,
                            }
                        }
                        if !send_or_cancel(&tx, Ok(*event), &mut cancel).await {
                            break;
                        }
                    }
                    Ok(V2cOutcome::Dropped) => {}
                    Err(error) => {
                        if !send_or_cancel(&tx, Err(error), &mut cancel).await {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn handle_v2c_datagram(
    datagram: &ReceivedDatagram,
    communities: &Option<Vec<Vec<u8>>>,
    tracker: &DropTracker,
    #[cfg(feature = "mib")] bundle: Option<&MibBundle>,
) -> Result<V2cOutcome, Error> {
    let message = match tracked_decode_message(&datagram.data) {
        Ok(message) => message,
        Err(_) => {
            tracker.record(
                classify_v2c_drop(&datagram.data),
                datagram.source_address,
                &datagram.data,
            );
            return Ok(V2cOutcome::Dropped);
        }
    };
    if !community_allowed(communities, &message.community) {
        tracker.record(
            DropReason::WrongCommunity,
            datagram.source_address,
            &datagram.data,
        );
        return Ok(V2cOutcome::Dropped);
    }
    let kind = message.pdu.kind();
    if !matches!(
        kind,
        PduKind::Trap | PduKind::SnmpV2Trap | PduKind::InformRequest
    ) {
        tracker.record(
            DropReason::NotNotification,
            datagram.source_address,
            &datagram.data,
        );
        return Ok(V2cOutcome::Dropped);
    }
    let reply = if kind == PduKind::InformRequest {
        Some(encode_v2c_inform_ack(&message).map_err(Error::Protocol)?)
    } else {
        None
    };
    let event = notification_event_from_message(
        &message,
        Some(datagram.source_address),
        #[cfg(feature = "mib")]
        bundle,
    )
    .map_err(Error::Protocol)?;
    Ok(V2cOutcome::Event {
        reply,
        event: Box::new(event),
    })
}

fn encode_v2c_inform_ack(message: &SnmpMessage) -> Result<Vec<u8>, ProtocolError> {
    let response = SnmpMessage {
        version: message.version,
        community: message.community.clone(),
        pdu: Pdu::response(
            message.pdu.request_id(),
            0,
            0,
            message.pdu.varbinds().to_vec(),
        ),
    };
    encode_message(&response)
}

#[cfg(feature = "v3")]
struct V3LoopContext {
    user: UsmUser,
    local_engine: UsmLocalEngine,
    codec: UsmModel,
    guard: V3ReplayGuard,
    counters: UsmStatsCounters,
    anchor: Duration,
    clock: Arc<dyn Clock>,
    #[cfg(feature = "mib")]
    bundle: Option<MibBundle>,
    tracker: Arc<DropTracker>,
}

#[cfg(feature = "v3")]
async fn v3_receive_loop(
    server: Arc<UdpServer>,
    ctx: V3LoopContext,
    tx: mpsc::Sender<Result<NotificationEvent, Error>>,
    mut cancel: watch::Receiver<bool>,
) {
    loop {
        if *cancel.borrow() {
            break;
        }
        tokio::select! {
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    break;
                }
            }
            datagram = server.receive() => {
                let Some(datagram) = datagram else { break; };
                let (effective_engine, _) = advance_local_engine(
                    &ctx.local_engine,
                    Some(ctx.anchor),
                    ctx.clock.monotonic(),
                );
                let current_engine_time = effective_engine.engine_time;
                let outcome = run_isolated("listener", || {
                    handle_v3_datagram(&datagram, &ctx, &effective_engine, current_engine_time)
                });
                match outcome {
                    Ok(V3Outcome::Event { reply, event }) => {
                        if let Some(reply) = reply {
                            match dispatch_reply(
                                || server.sendto(&reply, datagram.source_address),
                                &tx,
                                &mut cancel,
                            ).await
                            {
                                Dispatch::Continue => {}
                                Dispatch::ErrSent => continue,
                                Dispatch::ChannelClosed => break,
                            }
                        }
                        if !send_or_cancel(&tx, Ok(*event), &mut cancel).await {
                            break;
                        }
                    }
                    Ok(V3Outcome::Reply { reply }) => {
                        match dispatch_reply(
                            || server.sendto(&reply, datagram.source_address),
                            &tx,
                            &mut cancel,
                        ).await
                        {
                            Dispatch::ChannelClosed => break,
                            Dispatch::Continue | Dispatch::ErrSent => {}
                        }
                    }
                    Ok(V3Outcome::Dropped) => {}
                    Err(error) => {
                        if !send_or_cancel(&tx, Err(error), &mut cancel).await {
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "v3")]
fn handle_v3_datagram(
    datagram: &ReceivedDatagram,
    ctx: &V3LoopContext,
    effective_engine: &UsmLocalEngine,
    current_engine_time: u32,
) -> Result<V3Outcome, Error> {
    let decoded = match tracked_decode_v3(&datagram.data) {
        Ok(decoded) => decoded,
        Err(_) => {
            ctx.tracker.record(
                DropReason::UndecodableBer,
                datagram.source_address,
                &datagram.data,
            );
            return Ok(V3Outcome::Dropped);
        }
    };
    if is_discovery_probe(&decoded) {
        let count = ctx.counters.next_unknown_engine_ids();
        return match encode_discovery_report_with_count(
            &decoded,
            effective_engine,
            Some(current_engine_time),
            count,
        ) {
            Ok(report) => Ok(V3Outcome::Reply { reply: report }),
            Err(_) => {
                ctx.tracker.record(
                    DropReason::UndecodableBer,
                    datagram.source_address,
                    &datagram.data,
                );
                Ok(V3Outcome::Dropped)
            }
        };
    }

    if (decoded.view.msg_flags & MSG_FLAG_REPORTABLE != 0)
        && decoded.view.usm_params.engine_id != effective_engine.engine_id
    {
        let count = ctx.counters.next_unknown_engine_ids();
        let (ctx_eid, ctx_name, req_id) =
            crate::codec::v3::decode_scoped_pdu(&decoded.view.msg_data_bytes)
                .map(|(e, c, p)| (e, c, p.request_id()))
                .unwrap_or_else(|_| (Vec::new(), Vec::new(), 0));
        return match encode_unknown_engine_id_report(
            &decoded.view,
            &ctx_eid,
            &ctx_name,
            req_id,
            effective_engine,
            Some(current_engine_time),
            count,
        ) {
            Ok(report) => Ok(V3Outcome::Reply { reply: report }),
            Err(_) => Ok(V3Outcome::Dropped),
        };
    }

    let envelope = match decode_v3_notification_message(&decoded, &ctx.user, &ctx.codec) {
        Ok(Some(envelope)) => envelope,
        Ok(None) => {
            ctx.tracker.record(
                classify_v3_unmatched(&decoded, &ctx.user),
                datagram.source_address,
                &datagram.data,
            );
            return Ok(V3Outcome::Dropped);
        }
        Err(Error::Authentication) => {
            ctx.tracker.record(
                DropReason::AuthenticationFailed,
                datagram.source_address,
                &datagram.data,
            );
            return Ok(V3Outcome::Dropped);
        }
        Err(_) => {
            ctx.tracker.record(
                DropReason::UndecodableBer,
                datagram.source_address,
                &datagram.data,
            );
            return Ok(V3Outcome::Dropped);
        }
    };

    let params = &envelope.view.usm_params;
    let reply = if envelope.pdu.kind() == PduKind::InformRequest {
        if params.engine_id != effective_engine.engine_id {
            if envelope.view.msg_flags & MSG_FLAG_REPORTABLE != 0 {
                let count = ctx.counters.next_unknown_engine_ids();
                return match encode_unknown_engine_id_report(
                    &envelope.view,
                    &envelope.context_engine_id,
                    &envelope.context_name,
                    envelope.pdu.request_id(),
                    effective_engine,
                    Some(current_engine_time),
                    count,
                ) {
                    Ok(report) => Ok(V3Outcome::Reply { reply: report }),
                    Err(_) => Ok(V3Outcome::Dropped),
                };
            }
            ctx.tracker.record(
                DropReason::WrongUser,
                datagram.source_address,
                &datagram.data,
            );
            return Ok(V3Outcome::Dropped);
        }
        let boots_ok = u32::try_from(params.engine_boots).ok().is_some_and(|b| {
            b < MAX_ENGINE_TIME
                && effective_engine.engine_boots < MAX_ENGINE_TIME
                && b == effective_engine.engine_boots
        });
        let time_ok = u32::try_from(params.engine_time)
            .ok()
            .is_some_and(|t| t.abs_diff(current_engine_time) <= 150);
        if !(boots_ok && time_ok) {
            if envelope.view.msg_flags & MSG_FLAG_REPORTABLE != 0 {
                let count = ctx.counters.next_not_in_time_windows();
                return match encode_not_in_time_windows_report(
                    &V3ResponseContext {
                        view: &envelope.view,
                        context_engine_id: &envelope.context_engine_id,
                        context_name: &envelope.context_name,
                    },
                    envelope.pdu.request_id(),
                    &ctx.user,
                    effective_engine,
                    &ctx.codec,
                    Some(current_engine_time),
                    count,
                ) {
                    Ok(report) => Ok(V3Outcome::Reply { reply: report }),
                    Err(_) => Ok(V3Outcome::Dropped),
                };
            }
            ctx.tracker.record(
                DropReason::OutsideTimeWindow,
                datagram.source_address,
                &datagram.data,
            );
            return Ok(V3Outcome::Dropped);
        }
        Some(encode_inform_response(
            &envelope,
            &ctx.user,
            effective_engine,
            &ctx.codec,
            Some(current_engine_time),
        )?)
    } else {
        let verdict = ctx.guard.check_with_auth(
            &params.engine_id,
            params.engine_boots,
            params.engine_time,
            ctx.user.username(),
            &params.priv_params,
            auth_enabled(ctx.user.auth_protocol()),
        );
        if let Some(reason) = drop_reason_from_verdict(verdict) {
            ctx.tracker
                .record(reason, datagram.source_address, &datagram.data);
            return Ok(V3Outcome::Dropped);
        }
        None
    };

    let event = notification_event_from_v3_envelope(
        &envelope,
        Some(datagram.source_address),
        #[cfg(feature = "mib")]
        ctx.bundle.as_ref(),
    )
    .map_err(Error::Protocol)?;
    Ok(V3Outcome::Event {
        reply,
        event: Box::new(event),
    })
}

fn classify_v2c_drop(data: &[u8]) -> DropReason {
    match peek_message_version(data) {
        Ok(version) if !(version == SNMP_V1_VERSION || version == SNMP_V2C_VERSION) => {
            DropReason::UnsupportedVersion
        }
        _ => DropReason::UndecodableBer,
    }
}

#[cfg(test)]
static TEST_V2C_DECODE_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(all(test, feature = "v3"))]
static TEST_V3_DECODE_COUNT: AtomicU64 = AtomicU64::new(0);

fn tracked_decode_message(data: &[u8]) -> Result<SnmpMessage, ProtocolError> {
    #[cfg(test)]
    TEST_V2C_DECODE_COUNT.fetch_add(1, Ordering::Relaxed);
    decode_message(data)
}

#[cfg(feature = "v3")]
fn tracked_decode_v3(data: &[u8]) -> Result<V3DecodedDatagram, ProtocolError> {
    #[cfg(test)]
    TEST_V3_DECODE_COUNT.fetch_add(1, Ordering::Relaxed);
    V3DecodedDatagram::decode(data)
}

#[cfg(all(test, feature = "v3"))]
fn current_engine_time(local_engine: &UsmLocalEngine, anchor: Duration, clock: &dyn Clock) -> u32 {
    let elapsed = clock.monotonic().saturating_sub(anchor).as_secs() as u32;
    local_engine
        .engine_time
        .saturating_add(elapsed)
        .min(MAX_ENGINE_TIME)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::pdu::StandardPduKind;
    use crate::time::Clock;
    use crate::types::varbind::VarBind;
    use std::time::Duration;

    struct FakeClock {
        now: Mutex<Duration>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                now: Mutex::new(Duration::ZERO),
            }
        }

        fn advance(&self, seconds: u64) {
            *self.now.lock().unwrap() += Duration::from_secs(seconds);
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

    static DECODE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn drop_counts_reconcile_total_with_per_reason() {
        let counts = DropCounts::default();
        counts.record(DropReason::UndecodableBer);
        counts.record(DropReason::UndecodableBer);
        counts.record(DropReason::WrongCommunity);
        assert_eq!(counts.total(), 3);
        assert_eq!(counts.get(DropReason::UndecodableBer), 2);
        assert_eq!(counts.get(DropReason::WrongCommunity), 1);
        assert_eq!(counts.get(DropReason::NotNotification), 0);
        let sum: u64 = counts.iter().map(|(_reason, count)| count).sum();
        assert_eq!(sum, counts.total());
    }

    #[test]
    fn drop_warning_format_matches_reference() {
        let message = format_drop_message(
            DropReason::UndecodableBer,
            "127.0.0.1:40040".parse().unwrap(),
            b"not-snmp",
        );
        assert!(message.contains("undecodable-ber"), "{message}");
        assert!(message.contains("127.0.0.1:40040"), "{message}");
        assert!(message.contains("0x6e6f742d736e6d70"), "{message}");
    }

    #[test]
    fn drop_log_is_rate_limited_per_reason() {
        let fake = Arc::new(FakeClock::new());
        let tracker = DropTracker::new(fake.clone());
        tracker.record(
            DropReason::UndecodableBer,
            "127.0.0.1:1".parse().unwrap(),
            b"x",
        );
        let logged = tracker
            .last_log
            .lock()
            .unwrap()
            .get(&DropReason::UndecodableBer)
            .copied();
        assert_eq!(logged, Some(Duration::ZERO));
        tracker.record(
            DropReason::UndecodableBer,
            "127.0.0.1:1".parse().unwrap(),
            b"x",
        );
        let logged_again = tracker
            .last_log
            .lock()
            .unwrap()
            .get(&DropReason::UndecodableBer)
            .copied();
        assert_eq!(logged, logged_again);
        fake.advance(6);
        tracker.record(
            DropReason::UndecodableBer,
            "127.0.0.1:1".parse().unwrap(),
            b"x",
        );
        let logged_later = tracker
            .last_log
            .lock()
            .unwrap()
            .get(&DropReason::UndecodableBer)
            .copied();
        assert_eq!(logged_later, Some(Duration::from_secs(6)));
        tracker.record(
            DropReason::WrongCommunity,
            "127.0.0.1:1".parse().unwrap(),
            b"y",
        );
        assert_eq!(
            tracker
                .last_log
                .lock()
                .unwrap()
                .get(&DropReason::WrongCommunity)
                .copied(),
            Some(Duration::from_secs(6))
        );
    }

    #[test]
    fn classify_v2c_drop_picks_unsupported_version() {
        let mut bytes = vec![0x30, 0x07, 0x02, 0x01, 0x02];
        bytes.extend_from_slice(&[0x04, 0x02, 0x61, 0x61]);
        assert_eq!(classify_v2c_drop(&bytes), DropReason::UnsupportedVersion);
        assert_eq!(classify_v2c_drop(b"not-snmp"), DropReason::UndecodableBer);
        let mut bytes = vec![0x30, 0x07, 0x02, 0x01, 0x00];
        bytes.extend_from_slice(&[0x04, 0x02, 0x61, 0x61]);
        assert_eq!(classify_v2c_drop(&bytes), DropReason::UndecodableBer);
    }

    #[test]
    fn community_allowed_matches_reference() {
        assert!(community_allowed(&None, b"public"));
        assert!(community_allowed(
            &Some(vec![b"private".to_vec()]),
            b"private"
        ));
        assert!(!community_allowed(
            &Some(vec![b"private".to_vec()]),
            b"public"
        ));
    }

    #[tokio::test]
    async fn empty_communities_allow_list_is_rejected() {
        let err = NotificationListener::bind(
            ListenerConfig::v2c("127.0.0.1", 0).with_communities(Vec::new()),
        )
        .await
        .err()
        .expect("empty communities must be rejected");
        assert!(matches!(err, Error::InvalidInput(_)));
    }

    #[cfg(feature = "v3")]
    #[test]
    fn current_engine_time_advances_and_clamps() {
        let fake = FakeClock::new();
        let anchor = Duration::ZERO;
        let engine = UsmLocalEngine {
            engine_id: vec![1],
            engine_boots: 1,
            engine_time: 100,
        };
        assert_eq!(current_engine_time(&engine, anchor, &fake), 100);
        fake.advance(149);
        assert_eq!(current_engine_time(&engine, anchor, &fake), 249);
        fake.advance(2);
        assert_eq!(current_engine_time(&engine, anchor, &fake), 251);
        let maxed = UsmLocalEngine {
            engine_id: vec![1],
            engine_boots: 1,
            engine_time: MAX_ENGINE_TIME - 5,
        };
        fake.advance(100);
        assert_eq!(current_engine_time(&maxed, anchor, &fake), MAX_ENGINE_TIME);
    }

    #[test]
    fn config_defaults_are_sane() {
        let config = ListenerConfig::default();
        assert_eq!(config.host, "0.0.0.0");
        assert_eq!(config.port, 162);
        assert!(matches!(
            config.auth,
            ListenerAuth::V2c { communities: None }
        ));
    }

    #[test]
    fn run_isolated_surfaces_str_panic_as_protocol_error() {
        let err =
            run_isolated("listener", || -> Result<u32, Error> { panic!("boom") }).unwrap_err();
        assert!(
            err.to_string().contains("listener internal panic: boom"),
            "{err}"
        );
    }

    #[test]
    fn run_isolated_surfaces_string_panic_as_protocol_error() {
        let err = run_isolated("listener", || -> Result<u32, Error> {
            std::panic::panic_any(String::from("boom"))
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("listener internal panic: boom"),
            "{err}"
        );
    }

    #[test]
    fn run_isolated_passes_handler_errors_through() {
        let err = run_isolated("listener", || -> Result<u32, Error> {
            Err(Error::Protocol(ProtocolError::new("handler failure")))
        })
        .unwrap_err();
        assert!(err.to_string().contains("handler failure"), "{err}");
    }

    #[test]
    fn run_isolated_passes_values_through() {
        assert_eq!(run_isolated("listener", || Ok(42u32)).unwrap(), 42);
    }

    #[tokio::test]
    async fn dispatch_reply_send_failure_surfaces_err_event() {
        let (tx, mut rx) = mpsc::channel(4);
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        let dispatch = dispatch_reply(
            || async { Err(TransportError::io(std::io::Error::other("boom"))) },
            &tx,
            &mut cancel_rx,
        )
        .await;
        assert_eq!(dispatch, Dispatch::ErrSent);
        let item = rx.recv().await.expect("Err event delivered");
        assert!(matches!(item, Err(Error::Transport(_))));
    }

    #[tokio::test]
    async fn dispatch_reply_send_success_is_silent() {
        let (tx, mut rx) = mpsc::channel(4);
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        let dispatch = dispatch_reply(|| async { Ok(()) }, &tx, &mut cancel_rx).await;
        assert_eq!(dispatch, Dispatch::Continue);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), rx.recv())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn handle_v2c_datagram_surfaces_trap_event_without_ack() {
        let _guard = DECODE_TEST_LOCK.lock().await;
        let tracker = DropTracker::new(Arc::new(FakeClock::new()));
        let datagram = ReceivedDatagram {
            data: v2c_message(b"public", 7, StandardPduKind::SnmpV2Trap),
            source_address: "127.0.0.1:40000".parse().unwrap(),
        };
        match handle_v2c_datagram(
            &datagram,
            &None,
            &tracker,
            #[cfg(feature = "mib")]
            None,
        )
        .unwrap()
        {
            V2cOutcome::Event { reply, event } => {
                assert!(reply.is_none());
                assert_eq!(event.request_id, 7);
            }
            V2cOutcome::Dropped => panic!("valid trap must not be dropped"),
        }
    }

    #[tokio::test]
    async fn handle_v2c_datagram_encodes_inform_ack() {
        let _guard = DECODE_TEST_LOCK.lock().await;
        let tracker = DropTracker::new(Arc::new(FakeClock::new()));
        let datagram = ReceivedDatagram {
            data: v2c_message(b"public", 7, StandardPduKind::InformRequest),
            source_address: "127.0.0.1:40000".parse().unwrap(),
        };
        match handle_v2c_datagram(
            &datagram,
            &None,
            &tracker,
            #[cfg(feature = "mib")]
            None,
        )
        .unwrap()
        {
            V2cOutcome::Event { reply, event } => {
                let ack = reply.expect("informs get an ack");
                let decoded = decode_message(&ack).unwrap();
                assert_eq!(decoded.pdu.kind(), PduKind::Response);
                assert_eq!(decoded.pdu.request_id(), event.request_id);
            }
            V2cOutcome::Dropped => panic!("valid inform must not be dropped"),
        }
    }

    #[tokio::test]
    async fn listener_decodes_v2c_message_once_per_datagram() {
        let _guard = DECODE_TEST_LOCK.lock().await;
        TEST_V2C_DECODE_COUNT.store(0, Ordering::Relaxed);
        let listener = NotificationListener::bind(
            ListenerConfig::v2c("127.0.0.1", 0).with_clock(Arc::new(FakeClock::new())),
        )
        .await
        .unwrap();
        let addr = listener.local_addr();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for datagram in [
            b"not-snmp".to_vec(),
            vec![0x30, 0x05, 0x02, 0x01, 0x01],
            v2c_message(b"public", 9, StandardPduKind::SnmpV2Trap),
        ] {
            socket.send_to(&datagram, addr).await.unwrap();
        }
        let event = listener
            .recv()
            .await
            .expect("channel open")
            .expect("no error");
        assert_eq!(event.request_id, 9);
        assert_eq!(TEST_V2C_DECODE_COUNT.load(Ordering::Relaxed), 3);
    }

    #[cfg(feature = "v3")]
    #[tokio::test]
    async fn listener_decodes_v3_header_once_per_datagram() {
        let _guard = DECODE_TEST_LOCK.lock().await;
        TEST_V3_DECODE_COUNT.store(0, Ordering::Relaxed);
        let user = UsmUser::no_auth_no_priv("listener");
        let peer_engine = UsmLocalEngine {
            engine_id: [vec![0x80, 0x00, 0x01, 0x02, 0x03], vec![0x41; 12]].concat(),
            engine_boots: 7,
            engine_time: 111,
        };
        let probe_model = UsmModel::new(
            user.clone(),
            Vec::new(),
            None,
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        );
        let probe = probe_model.build_discovery_probe().unwrap();
        let wrong_user =
            v3_raw_notification(&UsmUser::no_auth_no_priv("other"), 1, peer_engine.clone());
        let valid = v3_raw_notification(&user, 2, peer_engine);

        let listener = NotificationListener::bind(
            ListenerConfig::v3(
                "127.0.0.1",
                0,
                user,
                UsmLocalEngine {
                    engine_id: [vec![0x80, 0x00, 0x01, 0x02, 0x03], vec![0x42; 12]].concat(),
                    engine_boots: 7,
                    engine_time: 111,
                },
            )
            .with_clock(Arc::new(FakeClock::new())),
        )
        .await
        .unwrap();
        let addr = listener.local_addr();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for datagram in [probe, wrong_user, b"not-snmp".to_vec(), valid] {
            socket.send_to(&datagram, addr).await.unwrap();
        }
        let event = listener
            .recv()
            .await
            .expect("channel open")
            .expect("no error");
        assert_eq!(event.request_id, 2);
        assert_eq!(TEST_V3_DECODE_COUNT.load(Ordering::Relaxed), 4);
    }

    fn v2c_message(community: &[u8], request_id: i32, kind: StandardPduKind) -> Vec<u8> {
        encode_message(&SnmpMessage {
            version: crate::codec::message::SnmpVersion::V2c,
            community: community.to_vec(),
            pdu: Pdu::standard(
                kind,
                request_id,
                vec![VarBind::new(
                    crate::types::oid::Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
                    crate::types::value::SnmpValue::Integer(7),
                )],
            ),
        })
        .unwrap()
    }

    #[cfg(feature = "v3")]
    fn v3_raw_notification(user: &UsmUser, request_id: i32, engine: UsmLocalEngine) -> Vec<u8> {
        let model = UsmModel::new(
            user.clone(),
            Vec::new(),
            Some(engine),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        );
        model
            .wrap_pdu(&Pdu::standard(
                StandardPduKind::SnmpV2Trap,
                request_id,
                vec![VarBind::new(
                    crate::types::oid::Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
                    crate::types::value::SnmpValue::Integer(7),
                )],
            ))
            .unwrap()
    }
}
