//! Regression tests for v0.2.3 hardening & bug fixes.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use trishul_snmp::codec::message::{SnmpMessage, SnmpVersion, decode_message, encode_message};
use trishul_snmp::codec::pdu::{Pdu, PduKind, StandardPduKind, V1TrapFields};
use trishul_snmp::error::TransportError;
use trishul_snmp::manager::walk::WalkOptions;
use trishul_snmp::manager::{Manager, V2cConfig};
use trishul_snmp::responder::{ObjectInput, ObjectValue, ResponderConfig, SnmpResponder};
use trishul_snmp::security::SecurityModel;
use trishul_snmp::security::community::CommunityModel;
use trishul_snmp::session::SnmpSession;
use trishul_snmp::target::Target;
use trishul_snmp::time::{FastRng, SystemClock, SystemRng};
use trishul_snmp::transport::dispatcher::RequestDispatcher;
use trishul_snmp::transport::shared::SharedUdpTransport;
use trishul_snmp::transport::udp::UdpTransport;
use trishul_snmp::types::oid::Oid;
use trishul_snmp::types::value::SnmpValue;
use trishul_snmp::types::varbind::{ErrorStatus, VarBind};

#[cfg(feature = "v3")]
use trishul_snmp::codec::v3::{
    MSG_FLAG_REPORTABLE, UsmSecurityParameters, decode_scoped_pdu, encode_scoped_pdu,
    encode_v3_message,
};
#[cfg(feature = "v3")]
use trishul_snmp::security::UnwrapOutcome;
#[cfg(feature = "v3")]
use trishul_snmp::security::usm::engine::{CachedEngineState, EngineCache, UsmKeyCache};
#[cfg(feature = "v3")]
use trishul_snmp::security::usm::kdf::{AuthProtocol, PrivProtocol, localize_ku, password_to_ku};
#[cfg(feature = "v3")]
use trishul_snmp::security::usm::privacy::{adapt_localized_key, localized_priv_key};
#[cfg(feature = "v3")]
use trishul_snmp::security::usm::{AuthKey, PrivKey, UsmLocalEngine, UsmModel, UsmUser};

#[tokio::test]
async fn c1_responder_getbulk_caps_total_varbinds_on_many_repeaters() {
    let mut objects: Vec<ObjectInput> = Vec::with_capacity(500);
    for i in 1..=500u32 {
        objects.push((
            Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1, i]).unwrap()),
            ObjectValue::Static(SnmpValue::OctetString(vec![b'x'; 32])),
        ));
    }
    let responder = Arc::new(
        SnmpResponder::bind(
            ResponderConfig::in_memory("127.0.0.1", 0, objects)
                .with_max_bulk_repetitions(1000)
                .with_max_response_bytes(2048),
        )
        .await
        .unwrap(),
    );
    let addr = responder.local_addr();
    let serve_handle = tokio::spawn({
        let r = Arc::clone(&responder);
        async move { r.serve(1).await }
    });

    // Craft a single GETBULK with 200 repeaters and max_repetitions=1000.
    let vbs: Vec<VarBind> = (0..200)
        .map(|_| {
            VarBind::new(
                Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1]).unwrap(),
                SnmpValue::Null,
            )
        })
        .collect();
    let req = encode_message(&SnmpMessage {
        version: SnmpVersion::V2c,
        community: b"public".to_vec(),
        pdu: Pdu::bulk(42, 0, 1000, vbs),
    })
    .unwrap();

    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&req, addr).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("responder answered promptly")
        .unwrap();
    assert!(n <= 2048, "response exceeded max_response_bytes: {n}");
    let decoded = decode_message(&buf[..n]).unwrap();
    assert_eq!(decoded.pdu.kind(), PduKind::Response);
    assert_eq!(decoded.pdu.request_id(), 42);

    responder.close();
    assert_eq!(serve_handle.await.unwrap().unwrap(), 1);
}

#[tokio::test]
async fn h1_responder_drops_empty_bulk_exceeding_tiny_max_response_bytes_without_exiting() {
    let responder = Arc::new(
        SnmpResponder::bind(
            ResponderConfig::in_memory(
                "127.0.0.1",
                0,
                vec![(
                    Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap()),
                    ObjectValue::Static(SnmpValue::Integer(1)),
                )],
            )
            .with_max_bulk_repetitions(10)
            // Smaller than even an empty SNMPv2c Response PDU.
            .with_max_response_bytes(16),
        )
        .await
        .unwrap(),
    );
    let addr = responder.local_addr();
    let serve = tokio::spawn({
        let r = Arc::clone(&responder);
        async move { r.serve_forever().await }
    });

    let req = encode_message(&SnmpMessage {
        version: SnmpVersion::V2c,
        community: b"public".to_vec(),
        pdu: Pdu::bulk(
            9,
            0,
            5,
            vec![VarBind::new(
                Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1]).unwrap(),
                SnmpValue::Null,
            )],
        ),
    })
    .unwrap();
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&req, addr).await.unwrap();
    let mut buf = [0u8; 1024];
    let recv = tokio::time::timeout(Duration::from_millis(120), sock.recv_from(&mut buf)).await;
    assert!(
        recv.is_err(),
        "oversized empty bulk reply should be dropped"
    );

    responder.close();
    assert_eq!(serve.await.unwrap().unwrap(), 0);
}

#[tokio::test]
async fn h2_shared_udp_transport_same_target_fanout_and_drop_cleanup() {
    let responder = Arc::new(
        SnmpResponder::bind(
            ResponderConfig::in_memory(
                "127.0.0.1",
                0,
                vec![
                    (
                        Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap()),
                        ObjectValue::Static(SnmpValue::OctetString(b"sysA".to_vec())),
                    ),
                    (
                        Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 5, 0]).unwrap()),
                        ObjectValue::Static(SnmpValue::OctetString(b"hostB".to_vec())),
                    ),
                ],
            )
            .with_max_bulk_repetitions(100)
            .with_max_response_bytes(65507),
        )
        .await
        .unwrap(),
    );
    let port = responder.local_addr().port();
    let serve = tokio::spawn({
        let r = Arc::clone(&responder);
        async move { r.serve_forever().await }
    });

    let shared = SharedUdpTransport::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    assert_eq!(shared.active_target_count(), 0);

    let cfg1 = V2cConfig::new("127.0.0.1", "public")
        .with_port(port)
        .with_timeout(Duration::from_secs(1))
        .with_retries(1);
    let cfg2 = V2cConfig::new("127.0.0.1", "public")
        .with_port(port)
        .with_timeout(Duration::from_secs(1))
        .with_retries(1);

    let mgr1 = Manager::connect_v2c_shared(cfg1, &shared).await.unwrap();
    let mgr2 = Manager::connect_v2c_shared(cfg2, &shared).await.unwrap();
    assert_eq!(shared.active_target_count(), 2);

    let (r1, r2) = tokio::join!(
        mgr1.get_one("1.3.6.1.2.1.1.1.0"),
        mgr2.get_one("1.3.6.1.2.1.1.5.0"),
    );
    assert_eq!(r1.unwrap().value, SnmpValue::OctetString(b"sysA".to_vec()));
    assert_eq!(r2.unwrap().value, SnmpValue::OctetString(b"hostB".to_vec()));

    // Closing mgr1 deregisters only mgr1; mgr2 stays functional.
    mgr1.close().await;
    assert_eq!(shared.active_target_count(), 1);
    let r2_again = mgr2.get_one("1.3.6.1.2.1.1.5.0").await.unwrap();
    assert_eq!(r2_again.value, SnmpValue::OctetString(b"hostB".to_vec()));

    // Dropping mgr2 without calling close() also deregisters via Drop.
    drop(mgr2);
    assert_eq!(shared.active_target_count(), 0);

    shared.close().await;
    responder.close();
    let _ = serve.await;
}

#[cfg(feature = "serde")]
#[test]
fn core_h1_oid_deserialize_enforces_validation_and_max_arcs() {
    assert!(serde_json::from_str::<Oid>("[]").is_err());
    assert!(serde_json::from_str::<Oid>("[1]").is_err());
    assert!(serde_json::from_str::<Oid>("[3, 0]").is_err());
    assert!(serde_json::from_str::<Oid>("[1, 40]").is_err());

    let too_many: Vec<u32> = std::iter::once(1)
        .chain(std::iter::repeat_n(3, 128))
        .collect();
    let json = serde_json::to_string(&too_many).unwrap();
    assert!(serde_json::from_str::<Oid>(&json).is_err());

    let valid: Oid = serde_json::from_str("[1, 3, 6, 1, 2, 1, 1, 1, 0]").unwrap();
    assert_eq!(valid.display(), "1.3.6.1.2.1.1.1.0");
}

#[cfg(feature = "v3")]
#[test]
fn core_h4_engine_cache_and_usm_key_cache_bounded_and_clear() {
    let ec = EngineCache::with_capacity(2);
    let s = |id: u8| CachedEngineState {
        engine_id: vec![0x80, 0, 0, 0, id],
        engine_boots: 1,
        engine_time: 10,
        monotonic_ref: Duration::from_secs(0),
    };
    ec.insert("host-a", 161, s(1));
    ec.insert("host-b", 161, s(2));
    ec.insert("host-c", 161, s(3));
    assert_eq!(ec.len(), 2);
    assert!(ec.get("host-a", 161).is_none());
    assert!(ec.get("host-b", 161).is_some());
    assert!(ec.get("host-c", 161).is_some());
    assert!(ec.remove("host-b", 161).is_some());
    assert_eq!(ec.len(), 1);

    let kc = UsmKeyCache::with_capacity(2);
    assert!(kc.is_empty());
    kc.clear();
    assert_eq!(kc.len(), 0);
}

#[cfg(feature = "v3")]
fn new_usm_model(user: UsmUser) -> UsmModel {
    UsmModel::new(
        user,
        Vec::new(),
        None,
        Arc::new(SystemClock),
        Arc::new(SystemRng),
    )
}

#[cfg(feature = "v3")]
#[test]
fn core_m1_adapt_localized_key_checks_length_and_3des_reeder_matches() {
    assert!(adapt_localized_key(&[0x11; 8], PrivProtocol::Aes128, AuthProtocol::Sha1).is_err());
    assert!(adapt_localized_key(&[0x11; 20], PrivProtocol::Des3Ede, AuthProtocol::Sha1).is_err());
    assert!(adapt_localized_key(&[0x11; 32], PrivProtocol::Des3Ede, AuthProtocol::Sha1).is_ok());

    // A 20-byte localized SHA-1 privacy key for 3DES-EDE must produce the exact
    // same cipher key as passphrase derivation (draft-reeder extension).
    let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04];
    let auth_pass = b"authpass1234";
    let priv_pass = b"privpass1234";
    let auth_kul = localize_ku(
        &password_to_ku(auth_pass, AuthProtocol::Sha1),
        &engine_id,
        AuthProtocol::Sha1,
    );
    let priv_kul = localize_ku(
        &password_to_ku(priv_pass, AuthProtocol::Sha1),
        &engine_id,
        AuthProtocol::Sha1,
    );
    assert_eq!(priv_kul.len(), 20);
    let expected_3des = localized_priv_key(
        priv_pass,
        &engine_id,
        AuthProtocol::Sha1,
        PrivProtocol::Des3Ede,
    )
    .unwrap();
    assert_eq!(expected_3des.len(), 32);

    let user_pass = UsmUser::auth_priv(
        "reeder",
        AuthProtocol::Sha1,
        AuthKey::passphrase(auth_pass.to_vec()),
        PrivProtocol::Des3Ede,
        PrivKey::passphrase(priv_pass.to_vec()),
    )
    .unwrap();
    let user_loc = UsmUser::auth_priv(
        "reeder",
        AuthProtocol::Sha1,
        AuthKey::localized(auth_kul.to_vec()),
        PrivProtocol::Des3Ede,
        PrivKey::localized(priv_kul.to_vec()),
    )
    .unwrap();

    let m_pass = new_usm_model(user_pass);
    let m_loc = new_usm_model(user_loc);
    m_pass.adopt_engine_state(engine_id.clone(), 1, 100);
    m_loc.adopt_engine_state(engine_id, 1, 100);

    let pdu = Pdu::standard(
        StandardPduKind::GetRequest,
        77,
        vec![VarBind::new(
            Oid::parse("1.3.6.1.2.1.1.1.0").unwrap(),
            SnmpValue::Null,
        )],
    );
    let wire = m_loc.wrap_pdu(&pdu).unwrap();
    match m_pass.unwrap_message(&wire) {
        UnwrapOutcome::Ok(decoded) => assert_eq!(decoded, pdu),
        other => panic!("expected Ok unwrap with matching draft-reeder 3DES key, got {other:?}"),
    }
}

#[cfg(feature = "v3")]
#[test]
fn core_m3_m8_scoped_pdu_rejects_v1_trap_and_v1_encode_symmetric() {
    let trap = Pdu::v1_trap(
        V1TrapFields {
            enterprise: Oid::parse("1.3.6.1.4.1.9999").unwrap(),
            agent_addr: Ipv4Addr::LOCALHOST,
            generic_trap: 6,
            specific_trap: 1,
            timestamp: 10,
        },
        Vec::new(),
    );
    assert!(encode_scoped_pdu(&[0x80, 0, 0, 0, 1], b"", &trap).is_err());

    // Hand-craft a ScopedPDU SEQUENCE containing a BER v1 Trap-PDU and verify decode rejects it.
    let v1_msg = encode_message(&SnmpMessage {
        version: SnmpVersion::V1,
        community: b"public".to_vec(),
        pdu: trap.clone(),
    })
    .unwrap();
    let trap_pos = v1_msg.iter().position(|&b| b == 0xA4).unwrap();
    let trap_bytes = &v1_msg[trap_pos..];
    let mut scoped_body = vec![0x04, 0x05, 0x80, 0, 0, 0, 1, 0x04, 0x00];
    scoped_body.extend_from_slice(trap_bytes);
    let mut scoped = vec![0x30, scoped_body.len() as u8];
    scoped.extend_from_slice(&scoped_body);
    assert!(decode_scoped_pdu(&scoped).is_err());

    // Symmetric v1/v2c encode checks.
    assert!(
        encode_message(&SnmpMessage {
            version: SnmpVersion::V2c,
            community: b"public".to_vec(),
            pdu: trap,
        })
        .is_err()
    );
    assert!(
        encode_message(&SnmpMessage {
            version: SnmpVersion::V1,
            community: b"public".to_vec(),
            pdu: Pdu::bulk(1, 0, 5, Vec::new()),
        })
        .is_err()
    );
}

#[cfg(feature = "v3")]
#[test]
fn core_m5_m7_usm_asymmetric_time_window_and_report_engine_id_bounds() {
    let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04];
    let user = UsmUser::auth_no_priv(
        "alice",
        AuthProtocol::Sha256,
        AuthKey::passphrase(b"authpass1234".to_vec()),
    )
    .unwrap();

    // M-5: peer clock >150s ahead of our estimate must be accepted and adopted.
    let manager = new_usm_model(user.clone());
    manager.adopt_engine_state(engine_id.clone(), 1, 100);
    let agent = new_usm_model(user.clone());
    agent.adopt_engine_state(engine_id.clone(), 1, 500); // 400s ahead!
    let resp = Pdu::response(55, 0, 0, Vec::new());
    let ahead_wire = agent.wrap_pdu(&resp).unwrap();
    match manager.unwrap_message(&ahead_wire) {
        UnwrapOutcome::Ok(pdu) => assert_eq!(pdu.request_id(), 55),
        other => panic!("expected Ok for peer clock >150s ahead, got {other:?}"),
    }

    // Peer clock >150s behind our estimate (now 500) must still be rejected.
    let stale_agent = new_usm_model(user);
    stale_agent.adopt_engine_state(engine_id, 1, 200); // 300s behind
    let stale_wire = stale_agent.wrap_pdu(&resp).unwrap();
    assert!(matches!(
        manager.unwrap_message(&stale_wire),
        UnwrapOutcome::NotForUs
    ));

    // M-7: REPORT with out-of-bounds (<5 bytes) engine_id is not adopted.
    let fresh = new_usm_model(UsmUser::no_auth_no_priv("alice"));
    let report = Pdu::standard(
        StandardPduKind::Report,
        1,
        vec![VarBind::new(
            Oid::from_arcs(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0]).unwrap(),
            SnmpValue::Counter32(1),
        )],
    );
    let short_eid = vec![0x01, 0x02, 0x03];
    let scoped = encode_scoped_pdu(&short_eid, b"", &report).unwrap();
    let usm = UsmSecurityParameters {
        engine_id: short_eid,
        engine_boots: 1,
        engine_time: 10,
        username: b"alice".to_vec(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    let wire = encode_v3_message(1, 65507, 0, &usm, &scoped).unwrap();
    assert!(matches!(
        fresh.unwrap_message(&wire),
        UnwrapOutcome::NotForUs
    ));
    assert!(fresh.peer_engine_id().is_empty());
}

struct ScriptedTransport {
    replies: Mutex<VecDeque<Vec<u8>>>,
    sent: Mutex<Vec<Vec<u8>>>,
}

impl ScriptedTransport {
    fn new(replies: Vec<Vec<u8>>) -> Self {
        Self {
            replies: Mutex::new(replies.into()),
            sent: Mutex::new(Vec::new()),
        }
    }
}

impl UdpTransport for ScriptedTransport {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
    fn close(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
    fn send(
        &self,
        data: &[u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        self.sent.lock().unwrap().push(data.to_vec());
        Box::pin(async { Ok(()) })
    }
    fn receive(
        &self,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + '_>> {
        let req_id = self
            .sent
            .lock()
            .unwrap()
            .last()
            .and_then(|raw| decode_message(raw).ok())
            .map(|m| m.pdu.request_id())
            .unwrap_or(1);
        let next = self.replies.lock().unwrap().pop_front().map(|raw| {
            let mut msg = decode_message(&raw).unwrap();
            let pdu = Pdu::response(
                req_id,
                msg.pdu.error_status(),
                msg.pdu.error_index(),
                msg.pdu.into_varbinds(),
            );
            msg.pdu = pdu;
            encode_message(&msg).unwrap()
        });
        Box::pin(async move { next.ok_or(TransportError::Timeout) })
    }
}

fn scripted_manager(version: SnmpVersion, replies: Vec<Pdu>) -> Manager {
    let encoded: Vec<Vec<u8>> = replies
        .into_iter()
        .map(|pdu| {
            encode_message(&SnmpMessage {
                version,
                community: b"public".to_vec(),
                pdu,
            })
            .unwrap()
        })
        .collect();
    let transport: Arc<dyn UdpTransport> = Arc::new(ScriptedTransport::new(encoded));
    let security = Arc::new(SecurityModel::Community(
        CommunityModel::new(b"public".to_vec(), version).unwrap(),
    ));
    let dispatcher = RequestDispatcher::new(
        Arc::clone(&transport),
        Arc::clone(&security),
        Duration::from_secs(1),
        0,
        Arc::new(FastRng),
    )
    .unwrap();
    let session = SnmpSession::from_parts(
        security,
        transport,
        dispatcher,
        #[cfg(feature = "mib")]
        None,
    );
    Manager::from_session(session, version)
}

#[tokio::test]
async fn runtime_m1_toobig_split_error_index_matches_returned_varbinds() {
    let oids = [
        Oid::parse("1.3.6.1.2.1.1.1.0").unwrap(),
        Oid::parse("1.3.6.1.2.1.1.2.0").unwrap(),
        Oid::parse("1.3.6.1.2.1.1.3.0").unwrap(),
        Oid::parse("1.3.6.1.2.1.1.4.0").unwrap(),
    ];
    let mgr = scripted_manager(
        SnmpVersion::V1,
        vec![
            Pdu::response(1, ErrorStatus::TooBig.as_raw(), 0, Vec::new()),
            Pdu::response(
                2,
                ErrorStatus::NoError.as_raw(),
                0,
                vec![
                    VarBind::new(oids[0].clone(), SnmpValue::Integer(1)),
                    VarBind::new(oids[1].clone(), SnmpValue::Integer(2)),
                ],
            ),
            Pdu::response(
                3,
                ErrorStatus::NoSuchName.as_raw(),
                2,
                vec![
                    VarBind::new(oids[2].clone(), SnmpValue::Null),
                    VarBind::new(oids[3].clone(), SnmpValue::Null),
                ],
            ),
        ],
    );
    let resp = mgr.get(oids.iter().cloned()).await.unwrap();
    assert_eq!(resp.error_status, ErrorStatus::NoSuchName);
    assert_eq!(resp.error_index, 4);
    assert_eq!(resp.varbinds.len(), 4);
    assert_eq!(resp.varbinds[(resp.error_index - 1) as usize].oid, oids[3]);
}

#[tokio::test]
async fn runtime_m2_walk_allow_non_increasing_skips_echoed_cursor_on_subsequent_rounds() {
    let root = Oid::parse("1.3.6.1.4.1.99999").unwrap();
    let x = Oid::parse("1.3.6.1.4.1.99999.1").unwrap();
    let y = Oid::parse("1.3.6.1.4.1.99999.2").unwrap();
    let mgr = scripted_manager(
        SnmpVersion::V2c,
        vec![
            // Round 1 yields X.
            Pdu::response(
                1,
                0,
                0,
                vec![VarBind::new(x.clone(), SnmpValue::Integer(10))],
            ),
            // Round 2 echoes cursor X before advancing to Y.
            Pdu::response(
                2,
                0,
                0,
                vec![
                    VarBind::new(x.clone(), SnmpValue::Integer(10)),
                    VarBind::new(y.clone(), SnmpValue::Integer(20)),
                ],
            ),
            // Round 3 finishes with EndOfMibView.
            Pdu::response(
                3,
                0,
                0,
                vec![VarBind::new(y.clone(), SnmpValue::EndOfMibView)],
            ),
        ],
    );
    let opts = WalkOptions::default()
        .with_bulk(false)
        .with_allow_non_increasing(true);
    let vbs = mgr.walk(root, opts).await.unwrap();
    assert_eq!(vbs.len(), 2);
    assert_eq!(vbs[0].oid, x);
    assert_eq!(vbs[1].oid, y);
}

#[tokio::test]
async fn runtime_m5_v1_get_bulk_breaks_early_when_all_columns_exhaust() {
    let oid = Oid::parse("1.3.6.1.4.1.99999.1").unwrap();
    let mgr = scripted_manager(
        SnmpVersion::V1,
        vec![Pdu::response(
            1,
            ErrorStatus::NoSuchName.as_raw(),
            1,
            vec![VarBind::new(oid.clone(), SnmpValue::Null)],
        )],
    );
    let resp = mgr.get_bulk([oid], 0, u32::MAX).await.unwrap();
    assert_eq!(resp.error_status, ErrorStatus::NoError);
    assert_eq!(resp.varbinds.len(), 1);
    assert_eq!(resp.varbinds[0].value, SnmpValue::EndOfMibView);
}

#[cfg(feature = "v3")]
#[tokio::test]
async fn runtime_m3_v3_listener_accepts_noauthnopriv_inform_without_time_window_check() {
    use trishul_snmp::notify::listener::{ListenerAuth, ListenerConfig, NotificationListener};

    let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04];
    let local_engine = UsmLocalEngine {
        engine_id: engine_id.clone(),
        engine_boots: 5,
        engine_time: 500,
    };
    let listener = NotificationListener::bind(ListenerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        auth: ListenerAuth::V3 {
            user: UsmUser::no_auth_no_priv("noauth"),
            local_engine,
        },
        ..ListenerConfig::default()
    })
    .await
    .unwrap();
    let addr = listener.local_addr();

    // Send an RFC-compliant noAuthNoPriv InformRequest with engine_boots=0, engine_time=0.
    let inform = Pdu::standard(
        StandardPduKind::InformRequest,
        123,
        vec![
            VarBind::new(
                Oid::parse("1.3.6.1.2.1.1.3.0").unwrap(),
                SnmpValue::TimeTicks(42),
            ),
            VarBind::new(
                Oid::parse("1.3.6.1.6.3.1.1.4.1.0").unwrap(),
                SnmpValue::ObjectIdentifier(Box::new(Oid::parse("1.3.6.1.6.3.1.1.5.1").unwrap())),
            ),
        ],
    );
    let scoped = encode_scoped_pdu(&engine_id, b"", &inform).unwrap();
    let usm = UsmSecurityParameters {
        engine_id,
        engine_boots: 0,
        engine_time: 0,
        username: b"noauth".to_vec(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    let wire = encode_v3_message(123, 65507, MSG_FLAG_REPORTABLE, &usm, &scoped).unwrap();

    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&wire, addr).await.unwrap();

    // Listener must deliver the Inform event AND send a Response ACK (not a Report).
    let event = tokio::time::timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("listener received inform")
        .unwrap();
    assert_eq!(event.unwrap().pdu_type, "inform-request");

    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("listener sent inform ack")
        .unwrap();
    let ack = trishul_snmp::codec::v3::decode_v3_message(&buf[..n]).unwrap();
    let (_, _, ack_pdu) = decode_scoped_pdu(&ack.msg_data_bytes).unwrap();
    assert_eq!(ack_pdu.kind(), PduKind::Response);
    assert_eq!(ack_pdu.request_id(), 123);

    listener.close().await;
}

#[cfg(feature = "mib")]
#[test]
fn runtime_l1_l2_mib_search_limit_zero_and_constrained_display_hint() {
    use trishul_snmp::mib::loader::load_bundle;

    let json = r#"{
        "schema_version": "1.1",
        "module": "TEST-MIB",
        "language": "SMIv2",
        "generated_by": "trishul-smi",
        "imports": {},
        "types": {
            "TestMac": {
                "class": "textualconvention",
                "base_type": "OCTET STRING",
                "display_hint": "1x:"
            }
        },
        "objects": {
            "testMacAddr": {
                "oid": "1.3.6.1.4.1.99999.1",
                "object_type": "OBJECT-TYPE",
                "class": "objecttype",
                "syntax": "TestMac (SIZE (6))"
            }
        },
        "notifications": {},
        "module_metadata": {}
    }"#;
    let tmp = std::env::temp_dir().join("trishul_v023_test_mib.json");
    std::fs::write(&tmp, json).unwrap();
    let bundle = load_bundle(&tmp).unwrap();
    let _ = std::fs::remove_file(&tmp);

    assert!(bundle.search("test", None, None, 0).is_empty());
    let vb = VarBind::new(
        Oid::parse("1.3.6.1.4.1.99999.1.0").unwrap(),
        SnmpValue::OctetString(vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
    );
    let enriched = bundle.enrich(vec![vb]);
    assert_eq!(enriched[0].display_value(), Some("aa:bb:cc:dd:ee:ff"));
}
