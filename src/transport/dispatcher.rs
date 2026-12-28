//! RequestDispatcher, request-id pool, dual-key leader-follower demux, and retry backoff

use crate::util::MutexExt;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;

use crate::codec::pdu::{Pdu, PduKind};
use crate::error::{Error, ProtocolError, TransportError};
use crate::security::{RawExchange, SecurityModel, UnwrapOutcome};
use crate::time::Rng;
use crate::transport::shared::SharedTargetTransport;
use crate::transport::udp::{UdpClient, UdpTransport};

/// Backoff policy applied between retry attempts in [`RequestDispatcher`].
///
/// The default policy is `Fixed { delay: Duration::ZERO }`, which retries
/// immediately after a timeout for full backward compatibility.
#[derive(Clone, Debug, PartialEq)]
pub enum RetryPolicy {
    /// Constant delay before each retry (`Duration::ZERO` retries immediately).
    Fixed {
        /// Wait duration before each retry attempt.
        delay: Duration,
    },
    /// Exponential backoff with optional symmetric uniform jitter.
    Exponential {
        /// Delay before the first retry (`retry_index == 0`).
        initial_delay: Duration,
        /// Upper bound on the base backoff delay before jitter is applied.
        max_delay: Duration,
        /// Growth multiplier per retry (values `< 1.0` or non-finite clamp to `1.0`).
        multiplier: f64,
        /// Symmetric jitter fraction in `0.0..=1.0` (e.g. `0.25` applies `±25%`
        /// uniform jitter around the base delay).
        jitter: f64,
    },
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self::Fixed {
            delay: Duration::ZERO,
        }
    }
}

impl RetryPolicy {
    /// Creates a fixed-delay retry policy.
    #[must_use]
    pub const fn fixed(delay: Duration) -> Self {
        Self::Fixed { delay }
    }

    /// Creates an exponential-backoff retry policy with `multiplier = 2.0` and
    /// `jitter = 0.25` (`±25%`).
    #[must_use]
    pub const fn exponential(initial_delay: Duration, max_delay: Duration) -> Self {
        Self::Exponential {
            initial_delay,
            max_delay,
            multiplier: 2.0,
            jitter: 0.25,
        }
    }

    /// Computes the backoff delay before retry `retry_index` (`0` = first retry
    /// after the initial attempt times out).
    #[must_use]
    pub fn delay_for_retry(&self, retry_index: u32, rng: &dyn Rng) -> Duration {
        match *self {
            Self::Fixed { delay } => delay,
            Self::Exponential {
                initial_delay,
                max_delay,
                multiplier,
                jitter,
            } => {
                if initial_delay.is_zero() || max_delay.is_zero() {
                    return Duration::ZERO;
                }
                let mult = if multiplier.is_finite() && multiplier >= 1.0 {
                    multiplier
                } else {
                    1.0
                };
                let max_secs = max_delay.as_secs_f64();
                let exp = i32::try_from(retry_index).unwrap_or(i32::MAX);
                let base_secs = (initial_delay.as_secs_f64() * mult.powi(exp)).min(max_secs);
                let j = if jitter.is_finite() {
                    jitter.clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let secs = if j > 0.0 {
                    let mut buf = [0u8; 8];
                    rng.fill_bytes(&mut buf);
                    let u = (u64::from_be_bytes(buf) as f64) / (u64::MAX as f64);
                    let factor = (1.0 - j) + (2.0 * j * u);
                    (base_secs * factor).max(0.0)
                } else {
                    base_secs
                };
                Duration::try_from_secs_f64(secs).unwrap_or(max_delay)
            }
        }
    }
}

/// A prepared (wrapped) request datagram with a reserved request id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedRequest {
    /// The reserved, encoded request id (or `0` for v1 trap).
    pub request_id: i32,
    /// The wrapped, ready-to-send datagram.
    pub encoded_message: Vec<u8>,
    /// Optional SNMPv3 `msgId` for dual-key demultiplexing.
    pub msg_id: Option<u32>,
    /// Optional original PDU so SNMPv3 retries can re-wrap with a fresh
    /// `msgId`, current `engine_time`, and fresh privacy salt.
    pub pdu: Option<Pdu>,
}

/// RAII guard releasing a reserved request id on drop — including when the
/// enclosing future is cancelled at an await point.
pub(crate) struct IdGuard<'a> {
    dispatcher: &'a RequestDispatcher,
    request_id: i32,
}

impl<'a> IdGuard<'a> {
    pub(crate) fn new(dispatcher: &'a RequestDispatcher, request_id: i32) -> Self {
        Self {
            dispatcher,
            request_id,
        }
    }
}

impl Drop for IdGuard<'_> {
    fn drop(&mut self) {
        self.dispatcher.release_request(self.request_id);
    }
}

/// The 31-bit request-id space reserved by SNMPv2 (RFC 3416 §4.1.5).
const REQUEST_ID_MASK: u32 = 0x7FFF_FFFF;
/// Maximum collision-avoidance probes when allocating a fresh `request_id`.
const MAX_REQUEST_ID_ATTEMPTS: usize = 1024;

type WaiterResult = Result<Pdu, Error>;
type WaiterSlot = Arc<Mutex<Option<oneshot::Sender<WaiterResult>>>>;
type RawSlot = Arc<Mutex<Option<oneshot::Sender<Result<Vec<u8>, Error>>>>>;

enum WaiterEntry {
    /// Zero-allocation fast path for v1/v2c requests (only keyed by `request_id`).
    Direct {
        token: u64,
        tx: oneshot::Sender<WaiterResult>,
    },
    /// Shared dual-key slot for SNMPv3 requests (keyed by both `request_id` and `msg_id`).
    Shared(WaiterSlot),
}

enum WaiterGuardKey {
    Direct(u64),
    Shared(WaiterSlot),
}

#[derive(Default)]
struct DemuxState {
    request_waiters: HashMap<i32, WaiterEntry>,
    msg_id_waiters: HashMap<u32, (i32, WaiterSlot)>,
    raw_waiters: HashMap<u32, RawSlot>,
    next_waiter_token: u64,
    has_leader: bool,
}

struct LeaderGuard<'a> {
    dispatcher: &'a RequestDispatcher,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        {
            let mut demux = self.dispatcher.demux.lock_unpoisoned();
            demux.has_leader = false;
        }
        self.dispatcher.leader_notify.notify_waiters();
    }
}

struct WaiterGuard<'a> {
    dispatcher: &'a RequestDispatcher,
    request_id: i32,
    msg_id: Option<u32>,
    key: WaiterGuardKey,
    disarmed: bool,
}

impl WaiterGuard<'_> {
    #[inline]
    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let mut demux = self.dispatcher.demux.lock_unpoisoned();
        match &self.key {
            WaiterGuardKey::Direct(token) => {
                if let Some(WaiterEntry::Direct {
                    token: existing_token,
                    ..
                }) = demux.request_waiters.get(&self.request_id)
                    && existing_token == token
                {
                    demux.request_waiters.remove(&self.request_id);
                }
            }
            WaiterGuardKey::Shared(slot) => {
                if let Some(WaiterEntry::Shared(existing)) =
                    demux.request_waiters.get(&self.request_id)
                    && Arc::ptr_eq(existing, slot)
                {
                    demux.request_waiters.remove(&self.request_id);
                }
                if let Some(mid) = self.msg_id
                    && let Some((_, existing)) = demux.msg_id_waiters.get(&mid)
                    && Arc::ptr_eq(existing, slot)
                {
                    demux.msg_id_waiters.remove(&mid);
                }
            }
        }
    }
}

struct RawWaiterGuard<'a> {
    dispatcher: &'a RequestDispatcher,
    msg_id: u32,
    slot: RawSlot,
}

impl Drop for RawWaiterGuard<'_> {
    fn drop(&mut self) {
        let mut demux = self.dispatcher.demux.lock_unpoisoned();
        if let Some(existing) = demux.raw_waiters.get(&self.msg_id)
            && Arc::ptr_eq(existing, &self.slot)
        {
            demux.raw_waiters.remove(&self.msg_id);
            self.dispatcher
                .raw_waiters_count
                .fetch_sub(1, Ordering::Release);
        }
    }
}

fn deadline_from_now(timeout: Duration) -> Instant {
    const MAX_FALLBACK_SECS: u64 = 10 * 365 * 24 * 3600;
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(MAX_FALLBACK_SECS))
}

#[cfg(feature = "v3")]
#[inline]
fn extract_v3_msg_id(data: &[u8]) -> Option<u32> {
    crate::codec::v3::peek_v3_msg_id(data)
}

#[cfg(not(feature = "v3"))]
fn extract_v3_msg_id(_data: &[u8]) -> Option<u32> {
    None
}

fn is_v3_security(security: &SecurityModel) -> bool {
    #[cfg(feature = "v3")]
    {
        matches!(security, SecurityModel::Usm(_))
    }
    #[cfg(not(feature = "v3"))]
    {
        let _ = security;
        false
    }
}

fn deliver_waiter_slot(slot: &WaiterSlot, result: WaiterResult) {
    let tx = slot.lock_unpoisoned().take();
    if let Some(tx) = tx {
        let _ = tx.send(result);
    }
}

#[inline]
fn deliver_waiter_entry(entry: WaiterEntry, result: WaiterResult) {
    match entry {
        WaiterEntry::Direct { tx, .. } => {
            let _ = tx.send(result);
        }
        WaiterEntry::Shared(slot) => deliver_waiter_slot(&slot, result),
    }
}

fn deliver_raw(slot: &RawSlot, result: Result<Vec<u8>, Error>) {
    let tx = slot.lock_unpoisoned().take();
    if let Some(tx) = tx {
        let _ = tx.send(result);
    }
}

fn check_response_pdu(result: WaiterResult) -> Result<Pdu, Error> {
    let pdu = result?;
    let kind = pdu.kind();
    if kind != PduKind::Response {
        return Err(Error::Protocol(ProtocolError::new(format!(
            "Expected RESPONSE PDU, received {kind:?}"
        ))));
    }
    Ok(pdu)
}

/// Dispatches request/response flows over a `UdpTransport`, owning the
/// request-id pool, dual-key (`request_id` + `msg_id`) leader-follower
/// demultiplexing, and the retry/timeout loop.
enum Transport {
    Udp(Arc<UdpClient>),
    Shared(Arc<SharedTargetTransport>),
    Custom(Arc<dyn UdpTransport>),
}

impl Transport {
    async fn send(&self, data: &[u8]) -> Result<(), TransportError> {
        match self {
            Self::Udp(client) => client.send_slice(data).await,
            Self::Shared(client) => client.send_slice(data).await,
            Self::Custom(client) => client.send(data).await,
        }
    }

    async fn receive(&self, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        match self {
            Self::Udp(client) => client.receive_datagram(timeout).await,
            Self::Shared(client) => client.receive_datagram(timeout).await,
            Self::Custom(client) => client.receive(timeout).await,
        }
    }

    async fn receive_and_route(
        &self,
        timeout: Duration,
        dispatcher: &RequestDispatcher,
    ) -> Result<(), TransportError> {
        match self {
            Self::Udp(client) => {
                client
                    .receive_datagram_with(timeout, |slice| dispatcher.route_inbound(slice))
                    .await
            }
            Self::Shared(client) => {
                client
                    .receive_datagram_with(timeout, |slice| dispatcher.route_inbound(slice))
                    .await
            }
            Self::Custom(client) => {
                let data = client.receive(timeout).await?;
                dispatcher.route_inbound(&data);
                Ok(())
            }
        }
    }
}

enum RequestIdPool {
    /// Lock-free randomly seeded 31-bit monotonic counter used on production
    /// UDP / SharedUDP transports (zero OS syscall and zero mutex per request).
    Atomic(AtomicU32),
    /// Rng-backed collision-checked set used on custom transports / test seams.
    RngSet(Mutex<HashSet<i32>>),
}

pub struct RequestDispatcher {
    client: Transport,
    security: Arc<SecurityModel>,
    timeout: Duration,
    retries: u32,
    retry_policy: RetryPolicy,
    id_pool: RequestIdPool,
    demux: Mutex<DemuxState>,
    raw_waiters_count: AtomicU32,
    leader_notify: Notify,
    rng: Arc<dyn Rng>,
}

impl RawExchange for RequestDispatcher {
    fn send_raw_and_receive<'a>(
        &'a self,
        datagram: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, Error>> + Send + 'a>> {
        Box::pin(self.send_raw_and_receive(datagram))
    }
}

impl RequestDispatcher {
    /// Creates a dispatcher. `timeout` must be non-zero.
    pub fn new(
        client: Arc<dyn UdpTransport>,
        security: Arc<SecurityModel>,
        timeout: Duration,
        retries: u32,
        rng: Arc<dyn Rng>,
    ) -> Result<Self, Error> {
        Self::from_transport(
            Transport::Custom(client),
            security,
            timeout,
            retries,
            rng,
            false,
        )
    }

    /// Creates a dispatcher backed directly by a [`UdpClient`], avoiding
    /// per-packet `Box::pin`, send buffer cloning, and per-request RNG syscalls.
    pub(crate) fn new_udp(
        client: Arc<UdpClient>,
        security: Arc<SecurityModel>,
        timeout: Duration,
        retries: u32,
        rng: Arc<dyn Rng>,
    ) -> Result<Self, Error> {
        Self::from_transport(
            Transport::Udp(client),
            security,
            timeout,
            retries,
            rng,
            true,
        )
    }

    /// Creates a dispatcher backed directly by a [`SharedTargetTransport`],
    /// avoiding per-packet `Box::pin` and send buffer cloning.
    pub(crate) fn new_shared(
        client: Arc<SharedTargetTransport>,
        security: Arc<SecurityModel>,
        timeout: Duration,
        retries: u32,
        rng: Arc<dyn Rng>,
    ) -> Result<Self, Error> {
        Self::from_transport(
            Transport::Shared(client),
            security,
            timeout,
            retries,
            rng,
            true,
        )
    }

    fn from_transport(
        client: Transport,
        security: Arc<SecurityModel>,
        timeout: Duration,
        retries: u32,
        rng: Arc<dyn Rng>,
        use_atomic_ids: bool,
    ) -> Result<Self, Error> {
        if timeout.is_zero() {
            return Err(Error::InvalidInput(
                "RequestDispatcher timeout must be greater than 0".to_string(),
            ));
        }
        let id_pool = if use_atomic_ids {
            let mut seed = [0u8; 4];
            rng.fill_bytes(&mut seed);
            let initial = (u32::from_be_bytes(seed) & REQUEST_ID_MASK).max(1);
            RequestIdPool::Atomic(AtomicU32::new(initial))
        } else {
            RequestIdPool::RngSet(Mutex::new(HashSet::new()))
        };
        Ok(Self {
            client,
            security,
            timeout,
            retries,
            retry_policy: RetryPolicy::default(),
            id_pool,
            demux: Mutex::new(DemuxState::default()),
            raw_waiters_count: AtomicU32::new(0),
            leader_notify: Notify::new(),
            rng,
        })
    }

    /// Configures the retry backoff policy applied between timed-out attempts.
    #[must_use]
    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Returns the configured retry backoff policy.
    #[must_use]
    pub fn retry_policy(&self) -> &RetryPolicy {
        &self.retry_policy
    }

    /// Currently reserved request ids (test/diagnostic surface).
    #[must_use]
    pub fn issued_request_ids(&self) -> Vec<i32> {
        let mut ids: Vec<i32> = match &self.id_pool {
            RequestIdPool::Atomic(_) => self
                .demux
                .lock_unpoisoned()
                .request_waiters
                .keys()
                .copied()
                .collect(),
            RequestIdPool::RngSet(issued) => issued.lock_unpoisoned().iter().copied().collect(),
        };
        ids.sort_unstable();
        ids
    }

    /// Generates a fresh request id: 31-bit positive `i32` (never zero).
    fn new_request_id(&self) -> Result<i32, Error> {
        match &self.id_pool {
            RequestIdPool::Atomic(counter) => loop {
                let id = (counter.fetch_add(1, Ordering::Relaxed) & REQUEST_ID_MASK) as i32;
                if id > 0 {
                    return Ok(id);
                }
            },
            RequestIdPool::RngSet(issued) => {
                let mut issued = issued.lock_unpoisoned();
                for _ in 0..MAX_REQUEST_ID_ATTEMPTS {
                    let mut buf = [0u8; 4];
                    self.rng.fill_bytes(&mut buf);
                    let id = (u32::from_be_bytes(buf) & REQUEST_ID_MASK) as i32;
                    if id > 0 && !issued.contains(&id) {
                        issued.insert(id);
                        return Ok(id);
                    }
                }
                Err(Error::Transport(TransportError::io(std::io::Error::other(
                    "Unable to allocate unique SNMP request_id after 1024 attempts",
                ))))
            }
        }
    }

    /// Releases a request id back to the pool (idempotent).
    pub fn release_request(&self, request_id: i32) {
        if let RequestIdPool::RngSet(issued) = &self.id_pool {
            issued.lock_unpoisoned().remove(&request_id);
        }
    }

    /// Reserves an id, builds the PDU, and wraps it through the security model.
    /// The id is released if wrapping fails.
    pub fn prepare_request(
        &self,
        kind: PduKind,
        varbinds: Vec<crate::types::varbind::VarBind>,
        error_status: i32,
        error_index: i32,
    ) -> Result<PreparedRequest, Error> {
        let request_id = self.new_request_id()?;
        let pdu = match Pdu::from_kind(kind, request_id, error_status, error_index, varbinds) {
            Ok(pdu) => pdu,
            Err(error) => {
                self.release_request(request_id);
                return Err(Error::Protocol(error));
            }
        };
        match self.security.wrap_pdu_with_msg_id(&pdu) {
            Ok((encoded_message, msg_id)) => Ok(PreparedRequest {
                request_id,
                encoded_message,
                msg_id,
                pdu: Some(pdu),
            }),
            Err(error) => {
                self.release_request(request_id);
                Err(error)
            }
        }
    }

    /// Sends a prepared request datagram without waiting.
    pub async fn send_only(&self, request: &PreparedRequest) -> Result<(), Error> {
        self.client
            .send(&request.encoded_message)
            .await
            .map_err(Error::Transport)
    }

    /// Sends a prepared request and waits for its matching response, retrying
    /// up to `retries + 1` times.
    pub async fn send_prepared_request(&self, request: PreparedRequest) -> Result<Pdu, Error> {
        let _guard = IdGuard::new(self, request.request_id);
        self.send_prepared_request_inner(&request).await
    }

    /// Sends a prepared request, returning the original `Pdu` alongside any
    /// error so `SnmpSession::exchange_with_recovery` can retry on
    /// `EngineRecovery` without cloning `varbinds` on the happy path.
    pub(crate) async fn send_prepared_request_recoverable(
        &self,
        request: PreparedRequest,
    ) -> Result<Pdu, Box<(Error, Option<Pdu>)>> {
        let _guard = IdGuard::new(self, request.request_id);
        match self.send_prepared_request_inner(&request).await {
            Ok(pdu) => Ok(pdu),
            Err(err) => Err(Box::new((err, request.pdu))),
        }
    }

    fn register_waiter(
        &self,
        request_id: i32,
        msg_id: Option<u32>,
    ) -> (oneshot::Receiver<WaiterResult>, WaiterGuard<'_>) {
        let (tx, rx) = oneshot::channel();
        let key = if let Some(mid) = msg_id {
            let slot: WaiterSlot = Arc::new(Mutex::new(Some(tx)));
            {
                let mut demux = self.demux.lock_unpoisoned();
                demux
                    .request_waiters
                    .insert(request_id, WaiterEntry::Shared(Arc::clone(&slot)));
                demux
                    .msg_id_waiters
                    .insert(mid, (request_id, Arc::clone(&slot)));
            }
            WaiterGuardKey::Shared(slot)
        } else {
            let token = {
                let mut demux = self.demux.lock_unpoisoned();
                demux.next_waiter_token = demux.next_waiter_token.wrapping_add(1);
                let token = demux.next_waiter_token;
                demux
                    .request_waiters
                    .insert(request_id, WaiterEntry::Direct { token, tx });
                token
            };
            WaiterGuardKey::Direct(token)
        };
        let guard = WaiterGuard {
            dispatcher: self,
            request_id,
            msg_id,
            key,
            disarmed: false,
        };
        (rx, guard)
    }

    fn register_raw_waiter(
        &self,
        mid: u32,
    ) -> (
        oneshot::Receiver<Result<Vec<u8>, Error>>,
        RawWaiterGuard<'_>,
    ) {
        let (tx, rx) = oneshot::channel();
        let slot: RawSlot = Arc::new(Mutex::new(Some(tx)));
        {
            let mut demux = self.demux.lock_unpoisoned();
            if demux.raw_waiters.insert(mid, Arc::clone(&slot)).is_none() {
                self.raw_waiters_count.fetch_add(1, Ordering::Release);
            }
        }
        let guard = RawWaiterGuard {
            dispatcher: self,
            msg_id: mid,
            slot,
        };
        (rx, guard)
    }

    async fn send_prepared_request_inner(&self, request: &PreparedRequest) -> Result<Pdu, Error> {
        let attempts = self.retries.saturating_add(1);
        for attempt in 0..attempts {
            if attempt > 0 {
                let backoff = self.retry_policy.delay_for_retry(attempt - 1, &*self.rng);
                crate::log::debug!(
                    request_id = request.request_id,
                    attempt,
                    max_attempts = attempts,
                    backoff_ms = backoff.as_millis() as u64,
                    "retrying SNMP request after timeout"
                );
                if !backoff.is_zero() {
                    tokio::time::sleep(backoff).await;
                }
            }
            let (encoded_owned, msg_id) = if attempt > 0
                && is_v3_security(&self.security)
                && let Some(pdu) = &request.pdu
            {
                let (rewrapped, mid) = self.security.wrap_pdu_with_msg_id(pdu)?;
                (Some(rewrapped), mid)
            } else {
                (None, request.msg_id)
            };
            let payload = encoded_owned.as_deref().unwrap_or(&request.encoded_message);
            // Register the waiter BEFORE sending so an already-active leader
            // task receiving an immediate reply can never drop our response.
            let (mut rx, mut waiter_guard) = self.register_waiter(request.request_id, msg_id);
            self.client.send(payload).await.map_err(Error::Transport)?;
            match self.wait_on_registered_waiter(&mut rx).await {
                Ok(pdu) => {
                    waiter_guard.disarm();
                    return Ok(pdu);
                }
                Err(Error::Timeout { .. }) => {
                    crate::log::debug!(
                        request_id = request.request_id,
                        attempt,
                        max_attempts = attempts,
                        "SNMP request attempt timed out"
                    );
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::Timeout { attempts })
    }

    /// Waits for a response matching `request_id`, releasing the id on exit.
    pub async fn receive_response(&self, request_id: i32) -> Result<Pdu, Error> {
        let _guard = IdGuard::new(self, request_id);
        let (mut rx, mut waiter_guard) = self.register_waiter(request_id, None);
        let res = self.wait_on_registered_waiter(&mut rx).await;
        if res.is_ok() {
            waiter_guard.disarm();
        }
        res
    }

    async fn wait_on_registered_waiter(
        &self,
        rx: &mut oneshot::Receiver<WaiterResult>,
    ) -> Result<Pdu, Error> {
        let deadline = deadline_from_now(self.timeout);

        loop {
            if let Ok(result) = rx.try_recv() {
                return check_response_pdu(result);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Timeout { attempts: 1 });
            }

            let is_leader = {
                let mut demux = self.demux.lock_unpoisoned();
                if !demux.has_leader {
                    demux.has_leader = true;
                    true
                } else {
                    false
                }
            };

            if is_leader {
                let _leader_guard = LeaderGuard { dispatcher: self };
                loop {
                    if let Ok(result) = rx.try_recv() {
                        return check_response_pdu(result);
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(Error::Timeout { attempts: 1 });
                    }
                    let remaining = deadline - now;
                    match self.client.receive_and_route(remaining, self).await {
                        Err(TransportError::Timeout) => {
                            return Err(Error::Timeout { attempts: 1 });
                        }
                        Err(other) => return Err(Error::Transport(other)),
                        Ok(()) => {}
                    }
                }
            } else {
                let notified = self.leader_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let leader_active = self.demux.lock_unpoisoned().has_leader;
                if !leader_active {
                    continue;
                }
                tokio::select! {
                    res = &mut *rx => {
                        return match res {
                            Ok(result) => check_response_pdu(result),
                            Err(_) => Err(Error::Timeout { attempts: 1 }),
                        };
                    }
                    _ = &mut notified => {}
                    _ = tokio::time::sleep_until(deadline) => {
                        return Err(Error::Timeout { attempts: 1 });
                    }
                }
            }
        }
    }

    fn route_inbound(&self, data: &[u8]) {
        let inbound_msg_id = if is_v3_security(&self.security) {
            extract_v3_msg_id(data)
        } else {
            None
        };
        if let Some(mid) = inbound_msg_id
            && self.raw_waiters_count.load(Ordering::Acquire) > 0
        {
            let raw_slot = {
                let mut demux = self.demux.lock_unpoisoned();
                if let Some(slot) = demux.raw_waiters.remove(&mid) {
                    self.raw_waiters_count.fetch_sub(1, Ordering::Release);
                    Some(slot)
                } else {
                    None
                }
            };
            if let Some(slot) = raw_slot {
                deliver_raw(&slot, Ok(data.to_vec()));
                return;
            }
        }

        match self.security.unwrap_message(data) {
            UnwrapOutcome::Ok(pdu) => {
                let request_id = pdu.request_id();
                let entry = {
                    let mut demux = self.demux.lock_unpoisoned();
                    let entry = demux.request_waiters.remove(&request_id);
                    if let Some(mid) = inbound_msg_id {
                        demux.msg_id_waiters.remove(&mid);
                    }
                    entry
                };
                if let Some(entry) = entry {
                    deliver_waiter_entry(entry, Ok(pdu));
                } else {
                    crate::log::debug!(
                        request_id,
                        bytes = data.len(),
                        "dropping inbound SNMP response with no matching waiter"
                    );
                }
            }
            UnwrapOutcome::NotForUs => {
                crate::log::trace!(
                    bytes = data.len(),
                    "dropping inbound SNMP datagram not matching session security"
                );
            }
            UnwrapOutcome::Malformed(err) => {
                let _ = &err;
                crate::log::debug!(
                    bytes = data.len(),
                    error = %err,
                    "dropping malformed inbound SNMP datagram"
                );
            }
            UnwrapOutcome::AuthFailed => {
                crate::log::debug!(
                    msg_id = ?inbound_msg_id,
                    "SNMPv3 inbound authentication failed"
                );
                if let Some(slot) = self.claim_error_waiter(inbound_msg_id) {
                    deliver_waiter_slot(&slot, Err(Error::Authentication));
                }
            }
            UnwrapOutcome::EngineRecoveryPending => {
                crate::log::debug!(
                    msg_id = ?inbound_msg_id,
                    "routing SNMPv3 engine time-window recovery report"
                );
                if let Some(slot) = self.claim_error_waiter(inbound_msg_id) {
                    let report = match inbound_msg_id {
                        Some(mid) => self.security.take_recovery_for_msg_id(mid),
                        None => self.security.take_recovery(),
                    };
                    if let Some(report) = report {
                        deliver_waiter_slot(&slot, Err(Error::EngineRecovery(report)));
                    }
                }
            }
        }
    }

    fn claim_error_waiter(&self, msg_id: Option<u32>) -> Option<WaiterSlot> {
        let mid = msg_id?;
        let mut demux = self.demux.lock_unpoisoned();
        let (request_id, slot) = demux.msg_id_waiters.remove(&mid)?;
        if let Some(WaiterEntry::Shared(existing)) = demux.request_waiters.get(&request_id)
            && Arc::ptr_eq(existing, &slot)
        {
            demux.request_waiters.remove(&request_id);
        }
        Some(slot)
    }

    /// Sends a raw datagram and returns the first decoded response (or the
    /// raw bytes for USM discovery), retrying on timeout.
    pub async fn send_raw_and_receive(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mid = extract_v3_msg_id(data).ok_or_else(|| {
            Error::Protocol(ProtocolError::new(
                "send_raw_and_receive requires an SNMPv3 msgID",
            ))
        })?;
        let attempts = self.retries.saturating_add(1);
        for attempt in 0..attempts {
            if attempt > 0 {
                let backoff = self.retry_policy.delay_for_retry(attempt - 1, &*self.rng);
                crate::log::debug!(
                    msg_id = mid,
                    attempt,
                    max_attempts = attempts,
                    backoff_ms = backoff.as_millis() as u64,
                    "retrying raw SNMPv3 exchange after timeout"
                );
                if !backoff.is_zero() {
                    tokio::time::sleep(backoff).await;
                }
            }
            // Register the raw waiter BEFORE sending to prevent lost wakeups.
            let (mut rx, _raw_guard) = self.register_raw_waiter(mid);
            self.client.send(data).await.map_err(Error::Transport)?;
            match self.wait_on_registered_raw(mid, &mut rx).await {
                Err(Error::Timeout { .. }) => {
                    crate::log::debug!(
                        msg_id = mid,
                        attempt,
                        max_attempts = attempts,
                        "raw SNMPv3 exchange attempt timed out"
                    );
                }
                other => return other,
            }
        }
        Err(Error::Timeout { attempts })
    }

    async fn wait_on_registered_raw(
        &self,
        mid: u32,
        rx: &mut oneshot::Receiver<Result<Vec<u8>, Error>>,
    ) -> Result<Vec<u8>, Error> {
        let deadline = deadline_from_now(self.timeout);

        loop {
            if let Ok(result) = rx.try_recv() {
                return result;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Timeout { attempts: 1 });
            }

            let is_leader = {
                let mut demux = self.demux.lock_unpoisoned();
                if !demux.has_leader {
                    demux.has_leader = true;
                    true
                } else {
                    false
                }
            };

            if is_leader {
                let _leader_guard = LeaderGuard { dispatcher: self };
                loop {
                    if let Ok(result) = rx.try_recv() {
                        return result;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(Error::Timeout { attempts: 1 });
                    }
                    let remaining = deadline - now;
                    match self.client.receive(remaining).await {
                        Err(TransportError::Timeout) => {
                            return Err(Error::Timeout { attempts: 1 });
                        }
                        Err(other) => return Err(Error::Transport(other)),
                        Ok(data) => {
                            if extract_v3_msg_id(&data) == Some(mid) {
                                return Ok(data);
                            }
                            self.route_inbound(&data);
                        }
                    }
                }
            } else {
                let notified = self.leader_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let leader_active = self.demux.lock_unpoisoned().has_leader;
                if !leader_active {
                    continue;
                }
                tokio::select! {
                    res = &mut *rx => {
                        return match res {
                            Ok(result) => result,
                            Err(_) => Err(Error::Timeout { attempts: 1 }),
                        };
                    }
                    _ = &mut notified => {}
                    _ = tokio::time::sleep_until(deadline) => {
                        return Err(Error::Timeout { attempts: 1 });
                    }
                }
            }
        }
    }

    /// Full request/response cycle for a manager-style PDU.
    pub async fn send_pdu(
        &self,
        kind: PduKind,
        varbinds: Vec<crate::types::varbind::VarBind>,
        error_status: i32,
        error_index: i32,
    ) -> Result<Pdu, Error> {
        let request = self.prepare_request(kind, varbinds, error_status, error_index)?;
        self.send_prepared_request(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::community::{CommunityModel, CommunityVersion};
    use crate::types::oid::Oid;
    use crate::types::value::SnmpValue;
    use crate::types::varbind::VarBind;

    struct DeterministicRng {
        next: Mutex<u32>,
    }

    impl Rng for DeterministicRng {
        fn fill_bytes(&self, buf: &mut [u8]) {
            let mut next = self.next.lock().unwrap();
            let value = *next;
            *next = next.wrapping_add(1);
            let bytes = value.to_be_bytes();
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot = bytes[i % bytes.len()];
            }
        }
    }

    struct ConstantRng(u32);

    impl Rng for ConstantRng {
        fn fill_bytes(&self, buf: &mut [u8]) {
            let bytes = self.0.to_be_bytes();
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot = bytes[i % bytes.len()];
            }
        }
    }

    struct ByteFillRng(u8);

    impl Rng for ByteFillRng {
        fn fill_bytes(&self, buf: &mut [u8]) {
            buf.fill(self.0);
        }
    }

    fn test_oid(arcs: &[u32]) -> Oid {
        Oid::from_arcs(arcs).unwrap()
    }

    fn test_varbind() -> Vec<VarBind> {
        vec![VarBind::new(
            test_oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]),
            SnmpValue::Null,
        )]
    }

    fn test_security() -> Arc<SecurityModel> {
        Arc::new(SecurityModel::Community(
            CommunityModel::new(b"public".to_vec(), CommunityVersion::V2c.into()).unwrap(),
        ))
    }

    #[test]
    fn retry_policy_default_is_zero_fixed() {
        let policy = RetryPolicy::default();
        let rng = ByteFillRng(0x80);
        assert_eq!(
            policy,
            RetryPolicy::Fixed {
                delay: Duration::ZERO
            }
        );
        assert_eq!(policy.delay_for_retry(0, &rng), Duration::ZERO);
        assert_eq!(policy.delay_for_retry(5, &rng), Duration::ZERO);
    }

    #[test]
    fn retry_policy_fixed_returns_constant_delay() {
        let policy = RetryPolicy::fixed(Duration::from_millis(125));
        let rng = ByteFillRng(0xFF);
        assert_eq!(policy.delay_for_retry(0, &rng), Duration::from_millis(125));
        assert_eq!(policy.delay_for_retry(3, &rng), Duration::from_millis(125));
    }

    #[test]
    fn retry_policy_exponential_progresses_and_clamps_to_max() {
        let policy = RetryPolicy::Exponential {
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_millis(500),
            multiplier: 2.0,
            jitter: 0.0,
        };
        let rng = ByteFillRng(0x00);
        assert_eq!(policy.delay_for_retry(0, &rng), Duration::from_millis(100));
        assert_eq!(policy.delay_for_retry(1, &rng), Duration::from_millis(200));
        assert_eq!(policy.delay_for_retry(2, &rng), Duration::from_millis(400));
        assert_eq!(policy.delay_for_retry(3, &rng), Duration::from_millis(500));
        assert_eq!(policy.delay_for_retry(20, &rng), Duration::from_millis(500));
    }

    #[test]
    fn retry_policy_exponential_jitter_stays_within_bounds() {
        let policy = RetryPolicy::Exponential {
            initial_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(2),
            multiplier: 2.0,
            jitter: 0.25,
        };
        // Min RNG (0x00) -> 0.75 * base; Max RNG (0xFF) -> 1.25 * base.
        let min_delay = policy.delay_for_retry(0, &ByteFillRng(0x00));
        let max_delay = policy.delay_for_retry(0, &ByteFillRng(0xFF));
        assert_eq!(min_delay, Duration::from_millis(150));
        assert_eq!(max_delay, Duration::from_millis(250));

        // On retry 1 (base = 400ms): [300ms, 500ms].
        let min_1 = policy.delay_for_retry(1, &ByteFillRng(0x00));
        let max_1 = policy.delay_for_retry(1, &ByteFillRng(0xFF));
        assert_eq!(min_1, Duration::from_millis(300));
        assert_eq!(max_1, Duration::from_millis(500));
    }

    #[test]
    fn new_request_ids_are_31_bit_nonzero_and_unique() {
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            test_security(),
            Duration::from_secs(1),
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(0),
            }),
        )
        .unwrap();
        let a = dispatcher.new_request_id().unwrap();
        let b = dispatcher.new_request_id().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert!((a as u32) & REQUEST_ID_MASK == a as u32);
        assert!((b as u32) & REQUEST_ID_MASK == b as u32);
    }

    #[test]
    fn new_request_id_bounds_collision_loop() {
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            test_security(),
            Duration::from_secs(1),
            1,
            Arc::new(ConstantRng(42)),
        )
        .unwrap();
        assert_eq!(dispatcher.new_request_id().unwrap(), 42);
        let err = dispatcher.new_request_id().unwrap_err();
        assert!(matches!(err, Error::Transport(_)));
    }

    #[test]
    fn request_ids_avoid_collisions_with_reserved_ids() {
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            test_security(),
            Duration::from_secs(1),
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(0),
            }),
        )
        .unwrap();
        let mut seen = HashSet::new();
        for _ in 0..100 {
            let id = dispatcher.new_request_id().unwrap();
            assert_ne!(id, 0);
            assert!(seen.insert(id), "collision: {id}");
        }
    }

    #[test]
    fn rejects_zero_timeout() {
        let err = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            test_security(),
            Duration::ZERO,
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(0),
            }),
        )
        .err()
        .expect("zero timeout must fail");
        assert!(matches!(err, Error::InvalidInput(_)));
    }

    #[test]
    fn prepare_request_reserves_an_id_and_release_frees_it() {
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            test_security(),
            Duration::from_secs(1),
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(1),
            }),
        )
        .unwrap();
        let request = dispatcher
            .prepare_request(PduKind::GetRequest, test_varbind(), 0, 0)
            .unwrap();
        assert_eq!(request.request_id, 1);
        assert_eq!(dispatcher.issued_request_ids(), vec![1]);
        dispatcher.release_request(request.request_id);
        assert!(dispatcher.issued_request_ids().is_empty());
    }

    #[test]
    fn release_request_is_idempotent() {
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            test_security(),
            Duration::from_secs(1),
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(1),
            }),
        )
        .unwrap();
        let request = dispatcher
            .prepare_request(PduKind::GetRequest, test_varbind(), 0, 0)
            .unwrap();
        dispatcher.release_request(request.request_id);
        dispatcher.release_request(request.request_id);
        assert!(dispatcher.issued_request_ids().is_empty());
    }

    #[test]
    fn deadline_from_now_saturates_for_duration_max() {
        let now = Instant::now();
        let deadline = deadline_from_now(Duration::MAX);
        assert!(deadline > now);
    }

    #[test]
    fn waiter_guard_drop_does_not_evict_replacement_waiter() {
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            test_security(),
            Duration::from_secs(1),
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(1),
            }),
        )
        .unwrap();

        let (_rx1, guard1) = dispatcher.register_waiter(42, Some(99));
        let (mut rx2, _guard2) = dispatcher.register_waiter(42, Some(99));
        // Dropping the older guard must not remove the replacement waiter.
        drop(guard1);

        let slot = dispatcher
            .demux
            .lock_unpoisoned()
            .request_waiters
            .remove(&42)
            .expect("replacement waiter must still be registered");
        deliver_waiter_entry(slot, Ok(Pdu::response(42, 0, 0, Vec::new())));
        assert_eq!(rx2.try_recv().unwrap().unwrap().request_id(), 42);
    }

    #[cfg(feature = "v3")]
    #[test]
    fn route_inbound_preserves_pending_recovery_when_no_waiter_matches() {
        use crate::codec::pdu::StandardPduKind;
        use crate::codec::v3::{UsmSecurityParameters, encode_scoped_pdu, encode_v3_message};
        use crate::security::usm::{UsmModel, UsmUser};
        use crate::time::{SystemClock, SystemRng};
        use crate::types::oid::Oid;
        use crate::types::value::SnmpValue;

        let usm_model = UsmModel::new(
            UsmUser::no_auth_no_priv("alice"),
            Vec::new(),
            None,
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        );
        let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04];
        let security = Arc::new(SecurityModel::Usm(Box::new(usm_model)));
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            Arc::clone(&security),
            Duration::from_secs(1),
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(1),
            }),
        )
        .unwrap();

        let report = Pdu::standard(
            StandardPduKind::Report,
            7,
            vec![VarBind::new(
                Oid::from_arcs(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0]).unwrap(),
                SnmpValue::Counter32(1),
            )],
        );
        let scoped = encode_scoped_pdu(&engine_id, b"", &report).unwrap();
        let params = UsmSecurityParameters {
            engine_id,
            engine_boots: 2,
            engine_time: 120,
            username: b"alice".to_vec(),
            auth_params: Vec::new(),
            priv_params: Vec::new(),
        };
        let wire = encode_v3_message(777, 65507, 0, &params, &scoped).unwrap();

        // No waiter registered: route_inbound must NOT consume pending_recovery.
        dispatcher.route_inbound(&wire);
        assert!(
            security.take_recovery().is_some(),
            "pending recovery report must not be silently consumed when no waiter matches"
        );
    }

    #[test]
    fn raw_waiters_count_tracks_register_drop_and_overwrite() {
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            test_security(),
            Duration::from_secs(1),
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(1),
            }),
        )
        .unwrap();

        assert_eq!(dispatcher.raw_waiters_count.load(Ordering::Acquire), 0);
        let (_rx1, guard1) = dispatcher.register_raw_waiter(100);
        assert_eq!(dispatcher.raw_waiters_count.load(Ordering::Acquire), 1);
        let (_rx2, guard2) = dispatcher.register_raw_waiter(100);
        // Overwriting the same msg_id must not double-count.
        assert_eq!(dispatcher.raw_waiters_count.load(Ordering::Acquire), 1);
        drop(guard1);
        // Dropping the superseded guard must not decrement the active entry.
        assert_eq!(dispatcher.raw_waiters_count.load(Ordering::Acquire), 1);
        drop(guard2);
        assert_eq!(dispatcher.raw_waiters_count.load(Ordering::Acquire), 0);
    }

    #[cfg(feature = "v3")]
    #[test]
    fn concurrent_v3_engine_recovery_delivers_both_waiters_and_cleans_demux() {
        use crate::codec::pdu::StandardPduKind;
        use crate::codec::v3::{UsmSecurityParameters, encode_scoped_pdu, encode_v3_message};
        use crate::security::usm::{UsmModel, UsmUser};
        use crate::time::{SystemClock, SystemRng};
        use crate::types::oid::Oid;
        use crate::types::value::SnmpValue;

        let usm_model = UsmModel::new(
            UsmUser::no_auth_no_priv("alice"),
            Vec::new(),
            None,
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        );
        let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04];
        let security = Arc::new(SecurityModel::Usm(Box::new(usm_model)));
        let dispatcher = RequestDispatcher::new(
            Arc::new(crate::transport::udp::UdpClient::new(
                "127.0.0.1".into(),
                161,
            )),
            Arc::clone(&security),
            Duration::from_secs(1),
            1,
            Arc::new(DeterministicRng {
                next: Mutex::new(1),
            }),
        )
        .unwrap();

        let make_report = |msg_id: i64, req_id: i32, engine_time: i64| {
            let report = Pdu::standard(
                StandardPduKind::Report,
                req_id,
                vec![VarBind::new(
                    Oid::from_arcs(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0]).unwrap(),
                    SnmpValue::Counter32(1),
                )],
            );
            let scoped = encode_scoped_pdu(&engine_id, b"", &report).unwrap();
            let params = UsmSecurityParameters {
                engine_id: engine_id.clone(),
                engine_boots: 2,
                engine_time,
                username: b"alice".to_vec(),
                auth_params: Vec::new(),
                priv_params: Vec::new(),
            };
            encode_v3_message(msg_id, 65507, 0, &params, &scoped).unwrap()
        };

        let (mut rx_a, mut guard_a) = dispatcher.register_waiter(11, Some(101));
        let (mut rx_b, mut guard_b) = dispatcher.register_waiter(12, Some(102));

        // Simulate both unwrap_message calls completing before either waiter
        // claims its recovery report.
        assert_eq!(
            security.unwrap_message(&make_report(101, 11, 120)),
            UnwrapOutcome::EngineRecoveryPending
        );
        assert_eq!(
            security.unwrap_message(&make_report(102, 12, 121)),
            UnwrapOutcome::EngineRecoveryPending
        );

        dispatcher.route_inbound(&make_report(101, 11, 120));
        dispatcher.route_inbound(&make_report(102, 12, 121));

        assert!(matches!(
            rx_a.try_recv().unwrap(),
            Err(Error::EngineRecovery(r)) if r.engine_time == 120
        ));
        assert!(matches!(
            rx_b.try_recv().unwrap(),
            Err(Error::EngineRecovery(r)) if r.engine_time == 121
        ));

        // Neither request_waiters nor msg_id_waiters should retain entries.
        guard_a.disarm();
        guard_b.disarm();
        let demux = dispatcher.demux.lock_unpoisoned();
        assert!(demux.request_waiters.is_empty());
        assert!(demux.msg_id_waiters.is_empty());
    }
}
