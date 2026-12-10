//! RequestDispatcher, request-id pool, dual-key leader-follower demux (← dispatcher.py)

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;

use crate::codec::pdu::{Pdu, PduKind};
use crate::error::{Error, ProtocolError, TransportError, UnwrapOutcome};
use crate::security::SecurityModel;
use crate::time::Rng;
use crate::transport::udp::UdpTransport;

/// A prepared (wrapped) request datagram with a reserved request id
/// (← dispatcher.py:PreparedRequest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedRequest {
    /// The reserved, encoded request id (or the v1 trap timestamp).
    pub request_id: u32,
    /// The wrapped, ready-to-send datagram.
    pub encoded_message: Vec<u8>,
    /// Optional SNMPv3 `msgId` for dual-key demultiplexing.
    pub msg_id: Option<u32>,
    /// Optional original PDU so SNMPv3 retries can re-wrap with a fresh
    /// `msgId`, current `engine_time`, and fresh privacy salt.
    pub pdu: Option<Pdu>,
}

/// RAII guard releasing a reserved request id on drop — including when the
/// enclosing future is cancelled at an await point. Without it a dropped
/// request would leak its id for the dispatcher's lifetime.
pub(crate) struct IdGuard<'a> {
    dispatcher: &'a RequestDispatcher,
    request_id: u32,
}

impl<'a> IdGuard<'a> {
    pub(crate) fn new(dispatcher: &'a RequestDispatcher, request_id: u32) -> Self {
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

#[derive(Default)]
struct DemuxState {
    request_waiters: HashMap<u32, WaiterSlot>,
    msg_id_waiters: HashMap<u32, WaiterSlot>,
    raw_waiters: HashMap<u32, RawSlot>,
    has_leader: bool,
}

struct LeaderGuard<'a> {
    dispatcher: &'a RequestDispatcher,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        {
            let mut demux = self
                .dispatcher
                .demux
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            demux.has_leader = false;
        }
        self.dispatcher.leader_notify.notify_waiters();
    }
}

struct WaiterGuard<'a> {
    dispatcher: &'a RequestDispatcher,
    request_id: u32,
    msg_id: Option<u32>,
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        let mut demux = self
            .dispatcher
            .demux
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        demux.request_waiters.remove(&self.request_id);
        if let Some(mid) = self.msg_id {
            demux.msg_id_waiters.remove(&mid);
        }
    }
}

struct RawWaiterGuard<'a> {
    dispatcher: &'a RequestDispatcher,
    msg_id: u32,
}

impl Drop for RawWaiterGuard<'_> {
    fn drop(&mut self) {
        let mut demux = self
            .dispatcher
            .demux
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        demux.raw_waiters.remove(&self.msg_id);
    }
}

fn extract_v3_msg_id(data: &[u8]) -> Option<u32> {
    crate::codec::v3::decode_v3_message(data)
        .ok()
        .and_then(|view| u32::try_from(view.msg_id).ok())
}

fn deliver_waiter(slot: &WaiterSlot, result: WaiterResult) {
    let tx = slot
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(tx) = tx {
        let _ = tx.send(result);
    }
}

fn deliver_raw(slot: &RawSlot, result: Result<Vec<u8>, Error>) {
    let tx = slot
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(tx) = tx {
        let _ = tx.send(result);
    }
}

fn check_response_pdu(result: WaiterResult) -> Result<Pdu, Error> {
    let pdu = result?;
    if pdu.kind != PduKind::Response {
        return Err(Error::Protocol(ProtocolError::new(format!(
            "Expected RESPONSE PDU, received {:?}",
            pdu.kind
        ))));
    }
    Ok(pdu)
}

/// Dispatches request/response flows over a `UdpTransport`, owning the
/// request-id pool, dual-key (`request_id` + `msg_id`) leader-follower
/// demultiplexing, and the retry/timeout loop (tokio::time, §7).
///
/// Holds the `Arc<SecurityModel>` so `unwrap_message` runs here (the
/// dispatcher is the only owner of the receive loop; §5.4).
pub struct RequestDispatcher {
    client: Arc<dyn UdpTransport>,
    security: Arc<SecurityModel>,
    timeout: Duration,
    retries: u32,
    issued: Mutex<HashSet<u32>>,
    demux: Mutex<DemuxState>,
    leader_notify: Notify,
    rng: Arc<dyn Rng>,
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
        if timeout.is_zero() {
            return Err(Error::InvalidInput(
                "RequestDispatcher timeout must be greater than 0".to_string(),
            ));
        }
        Ok(Self {
            client,
            security,
            timeout,
            retries,
            issued: Mutex::new(HashSet::new()),
            demux: Mutex::new(DemuxState::default()),
            leader_notify: Notify::new(),
            rng,
        })
    }

    /// Currently reserved request ids (test/diagnostic surface).
    #[must_use]
    pub fn issued_request_ids(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self
            .issued
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .copied()
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Generates a fresh request id: 31-bit (never zero), Rng-backed, and
    /// collision-checked against the reserved set (bounded to 1024 attempts).
    fn new_request_id(&self) -> Result<u32, Error> {
        let mut issued = self
            .issued
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for _ in 0..MAX_REQUEST_ID_ATTEMPTS {
            let mut buf = [0u8; 4];
            self.rng.fill_bytes(&mut buf);
            let id = u32::from_be_bytes(buf) & REQUEST_ID_MASK;
            if id != 0 && !issued.contains(&id) {
                issued.insert(id);
                return Ok(id);
            }
        }
        Err(Error::Transport(TransportError::Io(
            "Unable to allocate unique SNMP request_id after 1024 attempts".to_string(),
        )))
    }

    /// Releases a request id back to the pool (idempotent).
    pub fn release_request(&self, request_id: u32) {
        self.issued
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&request_id);
    }

    /// Reserves an id, builds the PDU, and wraps it through the security model
    /// (dispatcher.py:prepare_request). The id is released if wrapping fails.
    pub fn prepare_request(
        &self,
        kind: PduKind,
        varbinds: Vec<crate::types::varbind::VarBind>,
        error_status: i32,
        error_index: i32,
    ) -> Result<PreparedRequest, Error> {
        let request_id = self.new_request_id()?;
        let pdu = Pdu {
            kind,
            request_id,
            error_status,
            error_index,
            varbinds,
            v1_trap: None,
        };
        match self.security.wrap_pdu(&pdu) {
            Ok(encoded_message) => {
                let msg_id = if matches!(&*self.security, SecurityModel::Usm(_)) {
                    extract_v3_msg_id(&encoded_message)
                } else {
                    None
                };
                Ok(PreparedRequest {
                    request_id,
                    encoded_message,
                    msg_id,
                    pdu: Some(pdu),
                })
            }
            Err(error) => {
                self.release_request(request_id);
                Err(error)
            }
        }
    }

    /// Sends a prepared request datagram without waiting (dispatcher.py:send_only).
    pub async fn send_only(&self, request: &PreparedRequest) -> Result<(), Error> {
        self.client
            .send(&request.encoded_message)
            .await
            .map_err(Error::Transport)
    }

    /// Sends a prepared request and waits for its matching response, retrying
    /// up to `retries + 1` times. The request id is released on every exit
    /// path — including caller cancellation, via the `IdGuard` held across
    /// the whole exchange.
    pub async fn send_prepared_request(&self, request: PreparedRequest) -> Result<Pdu, Error> {
        let _guard = IdGuard::new(self, request.request_id);
        self.send_prepared_request_inner(&request).await
    }

    async fn send_prepared_request_inner(&self, request: &PreparedRequest) -> Result<Pdu, Error> {
        let attempts = self.retries.saturating_add(1);
        let mut saw_timeout = false;
        for attempt in 0..attempts {
            let (encoded_owned, msg_id) = if attempt > 0
                && matches!(&*self.security, SecurityModel::Usm(_))
                && let Some(pdu) = &request.pdu
            {
                let rewrapped = self.security.wrap_pdu(pdu)?;
                let mid = extract_v3_msg_id(&rewrapped);
                (Some(rewrapped), mid)
            } else {
                (None, request.msg_id)
            };
            let payload = encoded_owned.as_deref().unwrap_or(&request.encoded_message);
            self.client.send(payload).await.map_err(Error::Transport)?;
            match self.wait_for_response(request.request_id, msg_id).await {
                Ok(pdu) => return Ok(pdu),
                Err(Error::Timeout { .. }) => saw_timeout = true,
                Err(error) => return Err(error),
            }
        }
        debug_assert!(saw_timeout || attempts == 0);
        Err(Error::Timeout {
            attempts: u8::try_from(attempts).unwrap_or(u8::MAX),
        })
    }

    /// Waits for a response matching `request_id`, releasing the id on exit
    /// (including cancellation, via the `IdGuard`).
    pub async fn receive_response(&self, request_id: u32) -> Result<Pdu, Error> {
        let _guard = IdGuard::new(self, request_id);
        self.wait_for_response(request_id, None).await
    }

    async fn wait_for_response(&self, request_id: u32, msg_id: Option<u32>) -> Result<Pdu, Error> {
        let (tx, mut rx) = oneshot::channel();
        let slot: WaiterSlot = Arc::new(Mutex::new(Some(tx)));
        {
            let mut demux = self
                .demux
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            demux.request_waiters.insert(request_id, Arc::clone(&slot));
            if let Some(mid) = msg_id {
                demux.msg_id_waiters.insert(mid, Arc::clone(&slot));
            }
        }
        let _waiter_guard = WaiterGuard {
            dispatcher: self,
            request_id,
            msg_id,
        };
        let deadline = Instant::now() + self.timeout;

        loop {
            if let Ok(result) = rx.try_recv() {
                return check_response_pdu(result);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Timeout { attempts: 1 });
            }

            let is_leader = {
                let mut demux = self
                    .demux
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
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
                    match self.client.receive(remaining).await {
                        Err(TransportError::Timeout) => {
                            return Err(Error::Timeout { attempts: 1 });
                        }
                        Err(other) => return Err(Error::Transport(other)),
                        Ok(data) => {
                            self.route_inbound(&data, Some(&slot));
                        }
                    }
                }
            } else {
                let notified = self.leader_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                // Re-check after enabling notification so a leader drop in the
                // window cannot strand this follower.
                let leader_active = self
                    .demux
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .has_leader;
                if !leader_active {
                    continue;
                }
                tokio::select! {
                    res = &mut rx => {
                        return match res {
                            Ok(result) => check_response_pdu(result),
                            Err(_) => Err(Error::Timeout { attempts: 1 }),
                        };
                    }
                    _ = &mut notified => {
                        // Leader exited or handed off; loop to check rx or claim leadership.
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        return Err(Error::Timeout { attempts: 1 });
                    }
                }
            }
        }
    }

    fn route_inbound(&self, data: &[u8], fallback_slot: Option<&WaiterSlot>) {
        let inbound_msg_id = extract_v3_msg_id(data);
        if let Some(mid) = inbound_msg_id {
            let raw_slot = {
                let mut demux = self
                    .demux
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                demux.raw_waiters.remove(&mid)
            };
            if let Some(slot) = raw_slot {
                deliver_raw(&slot, Ok(data.to_vec()));
                return;
            }
        }

        match self.security.unwrap_message(data) {
            UnwrapOutcome::Ok(pdu) => {
                let slot = {
                    let mut demux = self
                        .demux
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    demux.request_waiters.remove(&pdu.request_id)
                };
                if let Some(slot) = slot {
                    deliver_waiter(&slot, Ok(pdu));
                }
            }
            UnwrapOutcome::NotForUs | UnwrapOutcome::Malformed(_) => {}
            UnwrapOutcome::AuthFailed => {
                let slot = self.claim_error_waiter(inbound_msg_id, None, fallback_slot);
                if let Some(slot) = slot {
                    deliver_waiter(&slot, Err(Error::Authentication));
                }
            }
            UnwrapOutcome::EngineRecoveryPending => {
                if let Some(report) = self.security.take_recovery() {
                    let slot = self.claim_error_waiter(inbound_msg_id, None, fallback_slot);
                    if let Some(slot) = slot {
                        deliver_waiter(&slot, Err(Error::EngineRecovery(report)));
                    }
                }
            }
        }
    }

    fn claim_error_waiter(
        &self,
        msg_id: Option<u32>,
        request_id: Option<u32>,
        fallback_slot: Option<&WaiterSlot>,
    ) -> Option<WaiterSlot> {
        let mut demux = self
            .demux
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mid) = msg_id
            && let Some(slot) = demux.msg_id_waiters.remove(&mid)
        {
            return Some(slot);
        }
        if let Some(rid) = request_id
            && let Some(slot) = demux.request_waiters.remove(&rid)
        {
            return Some(slot);
        }
        if let Some(fallback) = fallback_slot {
            return Some(Arc::clone(fallback));
        }
        if demux.request_waiters.len() == 1 {
            return demux.request_waiters.values().next().cloned();
        }
        None
    }

    /// Sends a raw datagram and returns the first decoded response (or the
    /// raw bytes for USM discovery), retrying on timeout
    /// (dispatcher.py:send_raw_and_receive).
    pub async fn send_raw_and_receive(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let attempts = self.retries.saturating_add(1);
        let msg_id = extract_v3_msg_id(data);
        for _ in 0..attempts {
            self.client.send(data).await.map_err(Error::Transport)?;
            match self.wait_for_raw(msg_id).await {
                Err(Error::Timeout { .. }) => {}
                other => return other,
            }
        }
        Err(Error::Timeout {
            attempts: u8::try_from(attempts).unwrap_or(u8::MAX),
        })
    }

    async fn wait_for_raw(&self, msg_id: Option<u32>) -> Result<Vec<u8>, Error> {
        let Some(mid) = msg_id else {
            return match self.client.receive(self.timeout).await {
                Err(TransportError::Timeout) => Err(Error::Timeout { attempts: 1 }),
                Err(other) => Err(Error::Transport(other)),
                Ok(reply) => Ok(reply),
            };
        };

        let (tx, mut rx) = oneshot::channel();
        let slot: RawSlot = Arc::new(Mutex::new(Some(tx)));
        {
            let mut demux = self
                .demux
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            demux.raw_waiters.insert(mid, Arc::clone(&slot));
        }
        let _raw_guard = RawWaiterGuard {
            dispatcher: self,
            msg_id: mid,
        };
        let deadline = Instant::now() + self.timeout;

        loop {
            if let Ok(result) = rx.try_recv() {
                return result;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Timeout { attempts: 1 });
            }

            let is_leader = {
                let mut demux = self
                    .demux
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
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
                            self.route_inbound(&data, None);
                        }
                    }
                }
            } else {
                let notified = self.leader_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let leader_active = self
                    .demux
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .has_leader;
                if !leader_active {
                    continue;
                }
                tokio::select! {
                    res = &mut rx => {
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

    /// Full request/response cycle for a manager-style PDU
    /// (dispatcher.py:send_pdu).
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
    use crate::security::community::CommunityModel;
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
            buf.copy_from_slice(&value.to_be_bytes());
        }
    }

    struct ConstantRng(u32);

    impl Rng for ConstantRng {
        fn fill_bytes(&self, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0.to_be_bytes());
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
            CommunityModel::new(b"public".to_vec(), crate::codec::message::SnmpVersion::V2c)
                .unwrap(),
        ))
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
        assert!(a & REQUEST_ID_MASK == a);
        assert!(b & REQUEST_ID_MASK == b);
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
}
