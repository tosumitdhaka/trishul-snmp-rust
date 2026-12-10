//! Loopback UDP fake agents that decode requests and script responses.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::Notify;

use trishul_snmp::codec::message::{SnmpMessage, decode_message, encode_message};
use trishul_snmp::codec::pdu::{Pdu, PduKind};
use trishul_snmp::codec::v3::{
    UsmSecurityParameters, decode_v3_message, encode_scoped_pdu, encode_v3_message,
};
use trishul_snmp::error::UnwrapOutcome;
use trishul_snmp::security::usm::UsmModel;
use trishul_snmp::types::oid::Oid;
use trishul_snmp::types::value::SnmpValue;
use trishul_snmp::types::varbind::VarBind;

use super::{oid, vb};

/// The reply an agent script produces for one request.
#[derive(Clone, Debug, Default)]
pub struct AgentReply {
    /// Response varbinds (the first varbind's OID answers the request).
    pub varbinds: Vec<VarBind>,
    /// Raw error-status for the response.
    pub error_status: i32,
    /// Raw error-index for the response.
    pub error_index: i32,
}

impl AgentReply {
    /// A clean response carrying the given varbinds.
    #[must_use]
    pub fn ok(varbinds: Vec<VarBind>) -> Self {
        Self {
            varbinds,
            error_status: 0,
            error_index: 0,
        }
    }

    /// A single endOfMibView varbind at the requested OID (normal walk end).
    #[must_use]
    pub fn eomv(requested: &Oid) -> Self {
        Self::ok(vec![vb(requested.arcs(), SnmpValue::EndOfMibView)])
    }

    /// An error response.
    #[must_use]
    pub fn error(status: i32, index: i32) -> Self {
        Self {
            varbinds: Vec::new(),
            error_status: status,
            error_index: index,
        }
    }
}

/// Response logic: given the requested (first-varbind) OID and PDU kind,
/// produce the reply.
pub type AgentLogic = Arc<dyn Fn(&Oid, PduKind) -> AgentReply + Send + Sync>;

/// Full-PDU response logic for multi-varbind GET/GETNEXT and real GETBULK
/// expansion.
pub type PduLogic = Arc<dyn Fn(&Pdu) -> AgentReply + Send + Sync>;

/// Fault-injection profile for [`FakeAgent::spawn_configured`].
#[derive(Clone, Debug, Default)]
pub struct FaultProfile {
    /// Delay before sending each reply.
    pub latency: Duration,
    /// Drop every Nth inbound request (0 = never drop).
    pub drop_every_n: usize,
    /// Send a duplicate reply every Nth request (0 = never duplicate).
    pub duplicate_every_n: usize,
    /// Hold the first reply and emit it after the second reply (out-of-order).
    pub reorder_pair: bool,
}

/// Configuration for [`FakeAgent::spawn_configured`].
pub struct FakeAgentConfig {
    /// Bind host (`"127.0.0.1"` or `"::1"`).
    pub host: String,
    /// Allowed communities for v1/v2c (`None` allows any community and echoes `"public"`).
    pub communities: Option<Vec<Vec<u8>>>,
    /// Optional v3 USM identity.
    pub usm: Option<AgentUsm>,
    /// Fault injection profile.
    pub faults: FaultProfile,
}

impl Default for FakeAgentConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            communities: None,
            usm: None,
            faults: FaultProfile::default(),
        }
    }
}

/// v3-side agent identity: the reply UsmModel (peer = the agent's own engine)
/// plus the authoritative engine parameters used for discovery REPORTs.
pub struct AgentUsm {
    /// The reply model; its peer state is the agent's own engine.
    pub model: Arc<UsmModel>,
    /// Authoritative engine id.
    pub engine_id: Vec<u8>,
    /// Authoritative engine boots.
    pub engine_boots: u32,
    /// Authoritative engine time.
    pub engine_time: u32,
}

/// A loopback UDP fake agent.
///
/// Decodes inbound messages, records what was requested, computes a reply via
/// the injected logic, and echoes back the request's version/community/
/// request-id. Teardown is automatic: dropping the last [`FakeAgent`] handle
/// signals the pump task to exit (also on test panics). Use [`FakeAgent::stop`]
/// for mid-test teardown.
pub struct FakeAgent {
    socket: Arc<UdpSocket>,
    requested_oids: Arc<Mutex<Vec<Oid>>>,
    requested_kinds: Arc<Mutex<Vec<PduKind>>>,
    requested_max_repetitions: Arc<Mutex<Vec<i32>>>,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    received_notify: Arc<Notify>,
    shutdown: tokio::sync::watch::Sender<bool>,
    local_addr: SocketAddr,
}

impl FakeAgent {
    /// Spawns an agent on an ephemeral IPv4 loopback port.
    pub async fn spawn(logic: AgentLogic) -> (Arc<FakeAgent>, u16) {
        let pdu_logic: PduLogic = Arc::new(move |pdu: &Pdu| {
            let requested = pdu
                .varbinds
                .first()
                .map(|v| v.oid.clone())
                .unwrap_or_else(|| oid(&[0, 0]));
            (logic)(&requested, pdu.kind)
        });
        Self::spawn_configured(pdu_logic, FakeAgentConfig::default())
            .await
            .expect("bind loopback")
    }

    /// Spawns a v3-capable agent on IPv4 loopback.
    pub async fn spawn_v3(logic: AgentLogic, usm: AgentUsm) -> (Arc<FakeAgent>, u16) {
        let pdu_logic: PduLogic = Arc::new(move |pdu: &Pdu| {
            let requested = pdu
                .varbinds
                .first()
                .map(|v| v.oid.clone())
                .unwrap_or_else(|| oid(&[0, 0]));
            (logic)(&requested, pdu.kind)
        });
        Self::spawn_configured(
            pdu_logic,
            FakeAgentConfig {
                usm: Some(usm),
                ..Default::default()
            },
        )
        .await
        .expect("bind loopback")
    }

    /// Spawns a configurable agent supporting full `&Pdu` inspection,
    /// IPv4/IPv6 binding, community filtering, and [`FaultProfile`].
    pub async fn spawn_configured(
        logic: PduLogic,
        config: FakeAgentConfig,
    ) -> std::io::Result<(Arc<FakeAgent>, u16)> {
        let socket = Arc::new(UdpSocket::bind((config.host.as_str(), 0)).await?);
        let local_addr = socket.local_addr()?;
        let port = local_addr.port();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let requested_oids = Arc::new(Mutex::new(Vec::new()));
        let requested_kinds = Arc::new(Mutex::new(Vec::new()));
        let requested_max_repetitions = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::new(Mutex::new(Vec::new()));
        let received_notify = Arc::new(Notify::new());
        let agent = Arc::new(FakeAgent {
            socket: Arc::clone(&socket),
            requested_oids: Arc::clone(&requested_oids),
            requested_kinds: Arc::clone(&requested_kinds),
            requested_max_repetitions: Arc::clone(&requested_max_repetitions),
            received: Arc::clone(&received),
            received_notify: Arc::clone(&received_notify),
            shutdown: shutdown_tx,
            local_addr,
        });
        let task_socket = Arc::clone(&socket);
        let task_logic = logic;
        let task_usm: Option<AgentUsm> = config.usm;
        let task_communities = config.communities;
        let faults = config.faults;
        let task_oids = Arc::clone(&requested_oids);
        let task_kinds = Arc::clone(&requested_kinds);
        let task_max_rep = Arc::clone(&requested_max_repetitions);
        let task_received = Arc::clone(&received);
        let task_notify = Arc::clone(&received_notify);
        let packet_counter = Arc::new(AtomicUsize::new(0));
        type ReorderSlot = Arc<Mutex<Option<(Vec<u8>, SocketAddr)>>>;
        let held_reorder: ReorderSlot = Arc::new(Mutex::new(None));

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    recv = task_socket.recv_from(&mut buf) => {
                        let (n, peer) = match recv {
                            Ok(result) => result,
                            Err(_) => break,
                        };
                        let data = buf[..n].to_vec();
                        task_received.lock().unwrap().push(data.clone());
                        task_notify.notify_waiters();

                        let seq = packet_counter.fetch_add(1, Ordering::Relaxed) + 1;
                        if faults.drop_every_n > 0 && seq.is_multiple_of(faults.drop_every_n) {
                            continue;
                        }

                        let reply_bytes: Option<Vec<u8>> = if let Ok(message) = decode_message(&data) {
                            if let Some(allowed) = &task_communities
                                && !allowed.iter().any(|c| c == &message.community)
                            {
                                None
                            } else {
                                let requested = message
                                    .pdu
                                    .varbinds
                                    .first()
                                    .map(|v| v.oid.clone())
                                    .unwrap_or_else(|| oid(&[0, 0]));
                                task_oids.lock().unwrap().push(requested);
                                task_kinds.lock().unwrap().push(message.pdu.kind);
                                task_max_rep.lock().unwrap().push(message.pdu.error_index);
                                let reply = (task_logic)(&message.pdu);
                                let reply_community = if task_communities.is_some() {
                                    message.community
                                } else {
                                    b"public".to_vec()
                                };
                                let response = SnmpMessage {
                                    version: message.version,
                                    community: reply_community,
                                    pdu: Pdu {
                                        kind: PduKind::Response,
                                        request_id: message.pdu.request_id,
                                        error_status: reply.error_status,
                                        error_index: reply.error_index,
                                        varbinds: reply.varbinds,
                                        v1_trap: None,
                                    },
                                };
                                encode_message(&response).ok()
                            }
                        } else if let Some(agent_usm) = &task_usm {
                            build_v3_reply(
                                &data,
                                agent_usm,
                                &task_logic,
                                &AgentRecords {
                                    oids: &task_oids,
                                    kinds: &task_kinds,
                                    max_repetitions: &task_max_rep,
                                },
                            )
                        } else {
                            None
                        };

                        if let Some(bytes) = reply_bytes {
                            let duplicate = faults.duplicate_every_n > 0
                                && seq.is_multiple_of(faults.duplicate_every_n);
                            let send_socket = Arc::clone(&task_socket);
                            let latency = faults.latency;
                            let held = Arc::clone(&held_reorder);
                            let reorder = faults.reorder_pair;

                            let do_send = async move {
                                if !latency.is_zero() {
                                    tokio::time::sleep(latency).await;
                                }
                                if reorder {
                                    let prev = {
                                        let mut guard = held.lock().unwrap();
                                        if let Some(prev) = guard.take() {
                                            Some(prev)
                                        } else {
                                            *guard = Some((bytes.clone(), peer));
                                            None
                                        }
                                    };
                                    if let Some((prev_bytes, prev_peer)) = prev {
                                        let _ = send_socket.send_to(&bytes, peer).await;
                                        let _ = send_socket.send_to(&prev_bytes, prev_peer).await;
                                    }
                                    return;
                                }
                                let _ = send_socket.send_to(&bytes, peer).await;
                                if duplicate {
                                    let _ = send_socket.send_to(&bytes, peer).await;
                                }
                            };
                            if !latency.is_zero() {
                                tokio::spawn(do_send);
                            } else {
                                do_send.await;
                            }
                        }
                    }
                }
            }
        });
        Ok((agent, port))
    }

    /// Spawns a plain agent that answers every request with an endOfMibView
    /// response (for tests that only need a listening socket).
    pub async fn spawn_plain() -> (Arc<FakeAgent>, u16) {
        Self::spawn(scripted_logic(
            Default::default(),
            Default::default(),
            false,
        ))
        .await
    }

    /// Stops the agent task.
    pub fn stop(&self) {
        let _ = self.shutdown.send(true);
    }

    /// The bound local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The bound port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Every OID carried by the first varbind of each decoded request.
    #[must_use]
    pub fn requested_oids(&self) -> Vec<Oid> {
        self.requested_oids.lock().unwrap().clone()
    }

    /// The PDU kind of each decoded request.
    #[must_use]
    pub fn requested_kinds(&self) -> Vec<PduKind> {
        self.requested_kinds.lock().unwrap().clone()
    }

    /// The raw error-index (GETBULK max-repetitions) of each decoded request.
    #[must_use]
    pub fn requested_max_repetitions(&self) -> Vec<i32> {
        self.requested_max_repetitions.lock().unwrap().clone()
    }

    /// Every raw datagram received.
    #[must_use]
    pub fn received(&self) -> Vec<Vec<u8>> {
        self.received.lock().unwrap().clone()
    }

    /// The number of decoded requests.
    #[must_use]
    pub fn request_count(&self) -> usize {
        self.requested_oids.lock().unwrap().len()
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// Waits using `Notify` until the agent has recorded at least `count`
/// datagrams or the deadline passes (no sleep polling).
pub async fn wait_for_datagrams(agent: &FakeAgent, count: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let notified = agent.received_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if agent.received().len() >= count {
            return;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return;
        }
    }
}

/// Scripted logic: a per-OID response map plus optional error responses and an
/// echo-request mode (← test_walk_quirks.py:QuirkAgent).
pub fn scripted_logic(
    script: HashMap<Oid, Vec<VarBind>>,
    error_script: HashMap<Oid, (i32, i32)>,
    echo_requests: bool,
) -> AgentLogic {
    Arc::new(move |requested, _kind| {
        if echo_requests {
            return AgentReply::ok(vec![vb(requested.arcs(), SnmpValue::Null)]);
        }
        if let Some((status, index)) = error_script.get(requested) {
            return AgentReply::error(*status, *index);
        }
        match script.get(requested) {
            Some(varbinds) => AgentReply::ok(varbinds.clone()),
            None => AgentReply::eomv(requested),
        }
    })
}

/// In-memory object-table logic: GET looks up exactly, GETNEXT returns the
/// next OID in table order, and past the end either answers endOfMibView or
/// (v1) noSuchName.
pub fn object_logic(mut objects: Vec<(Oid, SnmpValue)>, v1_no_such_name: bool) -> AgentLogic {
    objects.sort_by(|a, b| a.0.cmp(&b.0));
    Arc::new(move |requested, kind| match kind {
        PduKind::GetRequest => match objects.iter().find(|(oid, _)| oid == requested) {
            Some((_, value)) => AgentReply::ok(vec![vb(requested.arcs(), value.clone())]),
            None => {
                if v1_no_such_name {
                    AgentReply::error(2, 1)
                } else {
                    AgentReply::eomv(requested)
                }
            }
        },
        PduKind::GetNextRequest => match objects.iter().find(|(oid, _)| oid > requested) {
            Some((next_oid, value)) => AgentReply::ok(vec![vb(next_oid.arcs(), value.clone())]),
            None => {
                if v1_no_such_name {
                    AgentReply::error(2, 1)
                } else {
                    AgentReply::eomv(requested)
                }
            }
        },
        PduKind::GetBulkRequest => match objects.iter().find(|(oid, _)| oid > requested) {
            Some((next_oid, value)) => AgentReply::ok(vec![vb(next_oid.arcs(), value.clone())]),
            None => AgentReply::eomv(requested),
        },
        _ => AgentReply::eomv(requested),
    })
}

/// Full-PDU object-table logic: handles multi-varbind GET/GETNEXT and real
/// GETBULK repetition expansion.
pub fn multi_object_logic(mut objects: Vec<(Oid, SnmpValue)>, v1_no_such_name: bool) -> PduLogic {
    objects.sort_by(|a, b| a.0.cmp(&b.0));
    Arc::new(move |pdu: &Pdu| match pdu.kind {
        PduKind::GetRequest => {
            let mut out = Vec::with_capacity(pdu.varbinds.len());
            for (idx, req) in pdu.varbinds.iter().enumerate() {
                match objects.iter().find(|(oid, _)| oid == &req.oid) {
                    Some((_, value)) => out.push(VarBind::new(req.oid.clone(), value.clone())),
                    None => {
                        if v1_no_such_name {
                            return AgentReply::error(2, idx as i32 + 1);
                        }
                        out.push(VarBind::new(req.oid.clone(), SnmpValue::NoSuchObject));
                    }
                }
            }
            AgentReply::ok(out)
        }
        PduKind::GetNextRequest => {
            let mut out = Vec::with_capacity(pdu.varbinds.len());
            for (idx, req) in pdu.varbinds.iter().enumerate() {
                match objects.iter().find(|(oid, _)| oid > &req.oid) {
                    Some((next_oid, value)) => {
                        out.push(VarBind::new(next_oid.clone(), value.clone()))
                    }
                    None => {
                        if v1_no_such_name {
                            return AgentReply::error(2, idx as i32 + 1);
                        }
                        out.push(VarBind::new(req.oid.clone(), SnmpValue::EndOfMibView));
                    }
                }
            }
            AgentReply::ok(out)
        }
        PduKind::GetBulkRequest => {
            let non_repeaters = usize::try_from(pdu.non_repeaters()).unwrap_or(0);
            let max_repetitions = u32::min(pdu.max_repetitions(), 100);
            let split = non_repeaters.min(pdu.varbinds.len());
            let mut out = Vec::new();
            for req in &pdu.varbinds[..split] {
                match objects.iter().find(|(oid, _)| oid > &req.oid) {
                    Some((next_oid, value)) => {
                        out.push(VarBind::new(next_oid.clone(), value.clone()))
                    }
                    None => out.push(VarBind::new(req.oid.clone(), SnmpValue::EndOfMibView)),
                }
            }
            let mut cursors: Vec<Oid> = pdu.varbinds[split..]
                .iter()
                .map(|v| v.oid.clone())
                .collect();
            let mut exhausted = vec![false; cursors.len()];
            for _ in 0..max_repetitions {
                if exhausted.iter().all(|e| *e) {
                    break;
                }
                for (i, cur) in cursors.iter_mut().enumerate() {
                    if exhausted[i] {
                        out.push(VarBind::new(cur.clone(), SnmpValue::EndOfMibView));
                        continue;
                    }
                    match objects.iter().find(|(oid, _)| oid > cur) {
                        Some((next_oid, value)) => {
                            *cur = next_oid.clone();
                            out.push(VarBind::new(next_oid.clone(), value.clone()));
                        }
                        None => {
                            exhausted[i] = true;
                            out.push(VarBind::new(cur.clone(), SnmpValue::EndOfMibView));
                        }
                    }
                }
            }
            AgentReply::ok(out)
        }
        _ => AgentReply::ok(Vec::new()),
    })
}

/// An agent that never answers (drops inbound datagrams).
pub async fn silent_agent() -> (Arc<FakeAgent>, u16) {
    FakeAgent::spawn_configured(
        Arc::new(|_| AgentReply::default()),
        FakeAgentConfig {
            faults: FaultProfile {
                drop_every_n: 1,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .expect("bind loopback")
}

/// Shared record buffers for the v3 reply path.
struct AgentRecords<'a> {
    oids: &'a Arc<Mutex<Vec<Oid>>>,
    kinds: &'a Arc<Mutex<Vec<PduKind>>>,
    max_repetitions: &'a Arc<Mutex<Vec<i32>>>,
}

fn build_v3_reply(
    data: &[u8],
    agent_usm: &AgentUsm,
    logic: &PduLogic,
    records: &AgentRecords<'_>,
) -> Option<Vec<u8>> {
    let view = decode_v3_message(data).ok()?;
    if view.usm_params.engine_id.is_empty() {
        return discovery_report(view.msg_id, agent_usm).ok();
    }
    if let UnwrapOutcome::Ok(pdu) = agent_usm.model.unwrap_message(data) {
        let requested = pdu
            .varbinds
            .first()
            .map(|v| v.oid.clone())
            .unwrap_or_else(|| oid(&[0, 0]));
        records.oids.lock().unwrap().push(requested);
        records.kinds.lock().unwrap().push(pdu.kind);
        records
            .max_repetitions
            .lock()
            .unwrap()
            .push(pdu.error_index);
        let reply = (logic)(&pdu);
        let response = Pdu {
            kind: PduKind::Response,
            request_id: pdu.request_id,
            error_status: reply.error_status,
            error_index: reply.error_index,
            varbinds: reply.varbinds,
            v1_trap: None,
        };
        return agent_usm.model.wrap_pdu(&response).ok();
    }
    None
}

/// Builds a noAuth discovery REPORT carrying the agent's engine parameters.
fn discovery_report(msg_id: i64, agent_usm: &AgentUsm) -> Result<Vec<u8>, String> {
    let report = Pdu {
        kind: PduKind::Report,
        request_id: 1,
        error_status: 0,
        error_index: 0,
        varbinds: vec![vb(
            &[1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0],
            SnmpValue::Counter32(1),
        )],
        v1_trap: None,
    };
    let scoped =
        encode_scoped_pdu(&agent_usm.engine_id, b"", &report).map_err(|e| e.to_string())?;
    let usm = UsmSecurityParameters {
        engine_id: agent_usm.engine_id.clone(),
        engine_boots: i64::from(agent_usm.engine_boots),
        engine_time: i64::from(agent_usm.engine_time),
        username: Vec::new(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    encode_v3_message(msg_id, 65507, 0, &usm, &scoped).map_err(|e| e.to_string())
}

/// Builds a noAuth `usmStatsNotInTimeWindows` REPORT datagram — the
/// engine-recovery test helper (← test_engine_recovery.py:_build_report_bytes).
pub fn build_recovery_report(
    engine_id: &[u8],
    engine_boots: u32,
    engine_time: u32,
    username: &[u8],
) -> Vec<u8> {
    let report = Pdu {
        kind: PduKind::Report,
        request_id: 1,
        error_status: 0,
        error_index: 0,
        varbinds: vec![vb(
            &[1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0],
            SnmpValue::Counter32(1),
        )],
        v1_trap: None,
    };
    let scoped = encode_scoped_pdu(engine_id, b"", &report).expect("scoped pdu encodes");
    let usm = UsmSecurityParameters {
        engine_id: engine_id.to_vec(),
        engine_boots: i64::from(engine_boots),
        engine_time: i64::from(engine_time),
        username: username.to_vec(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    encode_v3_message(1, 65507, 0, &usm, &scoped).expect("report encodes")
}

/// Builds an agent-side UsmModel with its own engine adopted as peer state —
/// the model used to wrap RESPONSEs and verify inbound auth
/// (engine-recovery / v3 client tests).
pub fn usm_agent_model(
    user: trishul_snmp::security::usm::UsmUser,
    engine_id: Vec<u8>,
    engine_boots: u32,
    engine_time: u32,
) -> UsmModel {
    use trishul_snmp::time::SystemClock;
    let model = UsmModel::new(
        user,
        Vec::new(),
        None,
        Arc::new(SystemClock),
        Arc::new(crate::common::fake::CounterRng::new(7)),
    );
    model.adopt_engine_state(engine_id, engine_boots, engine_time);
    model
}
