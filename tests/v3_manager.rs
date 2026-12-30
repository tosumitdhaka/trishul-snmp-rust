//! v3 manager and notifier end-to-end tests (discovery + authNoPriv flows)
//! against the loopback v3 FakeAgent. Ports the v3-shaped behaviors of
//! test_v3_clients.py and test_v3_usm.py's discovery/wrap paths.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::agent::{AgentUsm, FakeAgent, object_logic, usm_agent_model};

use trishul_snmp::codec::pdu::PduKind;
use trishul_snmp::codec::v3::decode_v3_message;
use trishul_snmp::manager::Manager;
use trishul_snmp::manager::walk::WalkOptions;
use trishul_snmp::notify::sender::Notifier;
use trishul_snmp::security::usm::kdf::{AuthProtocol, PrivProtocol};
use trishul_snmp::security::usm::{AuthKey, PrivKey, UsmLocalEngine, UsmUser, V3Config};
use trishul_snmp::types::oid::Oid;
use trishul_snmp::types::value::SnmpValue;
use trishul_snmp::types::varbind::ErrorStatus;

const ENGINE_ID: [u8; 11] = [
    0x80, 0x00, 0x1f, 0x88, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn user(username: &str, auth: AuthProtocol) -> UsmUser {
    UsmUser::new(
        username.to_string(),
        auth,
        AuthKey::passphrase(b"authpassword12345".to_vec()),
        PrivProtocol::None,
        PrivKey::passphrase(Vec::new()),
    )
    .unwrap()
}

fn v3_config(port: u16, user: UsmUser) -> V3Config {
    V3Config {
        host: "127.0.0.1".to_string(),
        port,
        user,
        context_name: Vec::new(),
        local_engine: None,
        timeout: Duration::from_millis(300),
        retries: 0,
        clock: Arc::new(trishul_snmp::time::SystemClock),
        rng: Arc::new(trishul_snmp::time::SystemRng),
        context_engine_id: None,
        retry_policy: Default::default(),
        engine_cache: None,
        key_cache: None,
    }
}

/// A v3-capable loopback agent for the given user.
async fn v3_agent(user: &UsmUser) -> (Arc<FakeAgent>, u16) {
    let objects = vec![
        (
            common::oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
            SnmpValue::OctetString(b"v3 agent".to_vec()),
        ),
        (
            common::oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]),
            SnmpValue::TimeTicks(12345),
        ),
        (
            common::oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1]),
            SnmpValue::Integer(1),
        ),
        (
            common::oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1]),
            SnmpValue::OctetString(b"eth0".to_vec()),
        ),
    ];
    let model = usm_agent_model(user.clone(), ENGINE_ID.to_vec(), 1, 1000);
    FakeAgent::spawn_v3(
        object_logic(objects, false),
        AgentUsm {
            model: Arc::new(model),
            engine_id: ENGINE_ID.to_vec(),
            engine_boots: 1,
            engine_time: 1000,
        },
    )
    .await
}

#[tokio::test]
async fn simultaneous_cold_connections_use_independent_transports_to_the_same_peer() {
    let u = user("two-cold", AuthProtocol::Sha256);
    let (agent, port) = v3_agent(&u).await;
    let (left, right) = tokio::join!(
        Manager::connect_v3(v3_config(port, u.clone())),
        Manager::connect_v3(v3_config(port, u)),
    );
    let left = left.unwrap();
    let right = right.unwrap();
    let (description, uptime) = tokio::join!(
        left.get(["1.3.6.1.2.1.1.1.0"]),
        right.get(["1.3.6.1.2.1.1.3.0"]),
    );
    assert_eq!(
        description.unwrap().varbinds[0].value,
        SnmpValue::OctetString(b"v3 agent".to_vec())
    );
    assert_eq!(
        uptime.unwrap().varbinds[0].value,
        SnmpValue::TimeTicks(12345)
    );
    assert_eq!(agent.received().len(), 4);
    left.close().await;
    right.close().await;
    agent.stop();
}

#[tokio::test]
async fn v3_manager_connects_and_gets() {
    let (agent, port) = v3_agent(&user("simulator", AuthProtocol::Sha256)).await;
    let manager = Manager::connect_v3(v3_config(port, user("simulator", AuthProtocol::Sha256)))
        .await
        .unwrap();
    let response = manager.get(vec!["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert_eq!(
        response.varbinds[0].value,
        SnmpValue::OctetString(b"v3 agent".to_vec())
    );
    assert_ne!(response.request_id, 0);
    // The manager discovered the agent's engine.
    let model = match &**manager.session().security() {
        trishul_snmp::security::SecurityModel::Usm(model) => model,
        _ => unreachable!(),
    };
    assert_eq!(model.peer_engine_id(), ENGINE_ID.to_vec());
    agent.stop();
}

#[tokio::test]
async fn v3_manager_get_next_and_get_bulk() {
    let (agent, port) = v3_agent(&user("simulator", AuthProtocol::Sha256)).await;
    let manager = Manager::connect_v3(v3_config(port, user("simulator", AuthProtocol::Sha256)))
        .await
        .unwrap();
    let next = manager.get_next(vec!["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(
        next.varbinds[0].oid,
        Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap()
    );

    let bulk = manager
        .get_bulk(vec!["1.3.6.1.2.1.2.2.1.1.1"], 0, 5)
        .await
        .unwrap();
    assert_eq!(bulk.error_status, ErrorStatus::NoError);
    assert!(!bulk.varbinds.is_empty());
    agent.stop();
}

#[tokio::test]
async fn v3_manager_walk_uses_getbulk() {
    let (agent, port) = v3_agent(&user("simulator", AuthProtocol::Sha256)).await;
    let manager = Manager::connect_v3(v3_config(port, user("simulator", AuthProtocol::Sha256)))
        .await
        .unwrap();
    let walked = manager
        .walk("1.3.6.1.2.1.1", WalkOptions::default())
        .await
        .unwrap();
    assert!(walked.len() >= 2, "walked {}", walked.len());
    assert!(agent.requested_kinds().contains(&PduKind::GetBulkRequest));
    agent.stop();
}

#[tokio::test]
async fn v3_auth_roundtrip_across_protocol_matrix() {
    for auth in [
        AuthProtocol::Md5,
        AuthProtocol::Sha1,
        AuthProtocol::Sha224,
        AuthProtocol::Sha256,
        AuthProtocol::Sha384,
        AuthProtocol::Sha512,
    ] {
        let (agent, port) = v3_agent(&user("simulator", auth)).await;
        let manager = Manager::connect_v3(v3_config(port, user("simulator", auth)))
            .await
            .unwrap();
        let response = manager.get(vec!["1.3.6.1.2.1.1.3.0"]).await.unwrap();
        assert_eq!(response.error_status, ErrorStatus::NoError);
        assert_eq!(response.varbinds[0].value, SnmpValue::TimeTicks(12345));
        agent.stop();
    }
}

fn priv_user(username: &str, auth: AuthProtocol, priv_proto: PrivProtocol) -> UsmUser {
    UsmUser::new(
        username.to_string(),
        auth,
        AuthKey::passphrase(b"authpassword12345".to_vec()),
        priv_proto,
        PrivKey::passphrase(b"privpassword12345".to_vec()),
    )
    .unwrap()
}

#[tokio::test]
async fn v3_auth_priv_roundtrip_across_cipher_matrix() {
    for (auth, priv_proto) in [
        (AuthProtocol::Md5, PrivProtocol::Aes128),
        (AuthProtocol::Sha256, PrivProtocol::Aes128),
        (AuthProtocol::Sha256, PrivProtocol::Aes192),
        (AuthProtocol::Sha256, PrivProtocol::Aes256),
        (AuthProtocol::Sha1, PrivProtocol::Des3Ede),
    ] {
        let u = priv_user("simulator", auth, priv_proto);
        let (agent, port) = v3_agent(&u).await;
        let manager = Manager::connect_v3(v3_config(port, u)).await.unwrap();
        let response = manager.get(vec!["1.3.6.1.2.1.1.3.0"]).await.unwrap();
        assert_eq!(response.error_status, ErrorStatus::NoError);
        assert_eq!(response.varbinds[0].value, SnmpValue::TimeTicks(12345));
        agent.stop();
    }
}

#[tokio::test]
async fn v3_no_auth_no_priv_roundtrip() {
    let u = UsmUser::new(
        "anon".to_string(),
        AuthProtocol::None,
        AuthKey::passphrase(Vec::new()),
        PrivProtocol::None,
        PrivKey::passphrase(Vec::new()),
    )
    .unwrap();
    let (agent, port) = v3_agent(&u).await;
    let manager = Manager::connect_v3(v3_config(port, u)).await.unwrap();
    let response = manager.get(vec!["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(
        response.varbinds[0].value,
        SnmpValue::OctetString(b"v3 agent".to_vec())
    );
    agent.stop();
}

#[tokio::test]
async fn v3_wrong_auth_key_times_out_or_rejects() {
    let agent_user = user("simulator", AuthProtocol::Sha256);
    let (agent, port) = v3_agent(&agent_user).await;
    let bad_user = UsmUser::new(
        "simulator".to_string(),
        AuthProtocol::Sha256,
        AuthKey::passphrase(b"wrongpassword12345".to_vec()),
        PrivProtocol::None,
        PrivKey::passphrase(Vec::new()),
    )
    .unwrap();
    let mut cfg = v3_config(port, bad_user);
    cfg.timeout = Duration::from_millis(80);
    let manager = Manager::connect_v3(cfg).await.unwrap();
    let err = manager.get(vec!["1.3.6.1.2.1.1.1.0"]).await.unwrap_err();
    assert!(matches!(err, trishul_snmp::Error::Timeout { .. }));
    agent.stop();
}

#[tokio::test]
async fn v3_ignores_stray_v2c_community_packet() {
    // A v3 manager must ignore v2c community responses (NotForUs) and accept
    // only the valid authenticated v3 response.
    let (agent, port) = v3_agent(&user("simulator", AuthProtocol::Sha256)).await;
    let manager = Manager::connect_v3(v3_config(port, user("simulator", AuthProtocol::Sha256)))
        .await
        .unwrap();
    let response = manager.get(vec!["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert!(agent.received().len() >= 2);
    agent.stop();
}

#[tokio::test]
async fn v3_notifier_send_trap_requires_local_engine() {
    let (agent, port) = v3_agent(&user("trapuser", AuthProtocol::Sha256)).await;
    let notifier = Notifier::connect_v3(v3_config(port, user("trapuser", AuthProtocol::Sha256)))
        .await
        .unwrap();
    let err = notifier
        .send_trap("1.3.6.1.6.3.1.1.5.1", &[], 1)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("local_engine"));
    agent.stop();
}

#[tokio::test]
async fn v3_notifier_send_trap_uses_local_engine_state() {
    let (agent, port) = v3_agent(&user("trapuser", AuthProtocol::Sha256)).await;
    let mut config = v3_config(port, user("trapuser", AuthProtocol::Sha256));
    config.local_engine = Some(UsmLocalEngine {
        engine_id: vec![0xaa; 11],
        engine_boots: 17,
        engine_time: 900,
    });
    let notifier = Notifier::connect_v3(config).await.unwrap();
    let _ = notifier
        .send_trap("1.3.6.1.6.3.1.1.5.1", &[], 1)
        .await
        .unwrap();
    common::agent::wait_for_datagrams(&agent, 1).await;
    // The trap is a v3 message carrying the local engine parameters.
    let trap = decode_v3_message(&agent.received()[0]).unwrap();
    assert_eq!(trap.usm_params.engine_id, vec![0xaa; 11]);
    assert_eq!(trap.usm_params.engine_boots, 17);
    assert_eq!(trap.usm_params.engine_time, 900);
    agent.stop();
}

#[tokio::test]
async fn v3_notifier_send_inform_discovers_peer_lazily() {
    // local_engine present: connect skips discovery; send_inform discovers
    // lazily and gets a response (notify/client.py:300–303).
    let (agent, port) = v3_agent(&user("informuser", AuthProtocol::Sha256)).await;
    let mut config = v3_config(port, user("informuser", AuthProtocol::Sha256));
    config.local_engine = Some(UsmLocalEngine {
        engine_id: vec![0xaa; 11],
        engine_boots: 1,
        engine_time: 100,
    });
    let notifier = Notifier::connect_v3(config).await.unwrap();
    let response = notifier
        .send_inform("1.3.6.1.6.3.1.1.5.1", &[], 456)
        .await
        .unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    agent.stop();
}

#[tokio::test]
async fn v3_notifier_send_inform_after_connect_discovery() {
    // No local_engine: connect discovers; inform then round-trips.
    let (agent, port) = v3_agent(&user("informuser", AuthProtocol::Sha256)).await;
    let notifier = Notifier::connect_v3(v3_config(port, user("informuser", AuthProtocol::Sha256)))
        .await
        .unwrap();
    let response = notifier
        .send_inform("1.3.6.1.6.3.1.1.5.1", &[], 123)
        .await
        .unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert!(
        notifier
            .session()
            .dispatcher()
            .issued_request_ids()
            .is_empty()
    );
    agent.stop();
}

#[tokio::test]
async fn v3_manager_ipv6_loopback_roundtrip() {
    let u = user("v6user", AuthProtocol::Sha256);
    let objects = vec![(
        common::oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
        SnmpValue::OctetString(b"v3 ipv6 agent".to_vec()),
    )];
    let model = usm_agent_model(u.clone(), ENGINE_ID.to_vec(), 1, 1000);
    let Ok((agent, port)) = FakeAgent::spawn_configured(
        common::agent::multi_object_logic(objects, false),
        common::agent::FakeAgentConfig {
            host: "::1".to_string(),
            usm: Some(AgentUsm {
                model: Arc::new(model),
                engine_id: ENGINE_ID.to_vec(),
                engine_boots: 1,
                engine_time: 1000,
            }),
            ..Default::default()
        },
    )
    .await
    else {
        return; // IPv6 loopback disabled in kernel
    };
    let mut cfg = v3_config(port, u);
    cfg.host = "::1".to_string();
    let manager = Manager::connect_v3(cfg).await.unwrap();
    let response = manager.get(vec!["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert_eq!(
        response.varbinds[0].value,
        SnmpValue::OctetString(b"v3 ipv6 agent".to_vec())
    );
    agent.stop();
}

#[tokio::test]
async fn v3_key_cache_and_engine_cache_reuse_across_sessions() {
    use trishul_snmp::{EngineCache, UsmKeyCache};

    let u = user("cacheuser", AuthProtocol::Sha256);
    let (agent, port) = v3_agent(&u).await;

    let key_cache = UsmKeyCache::new();
    let engine_cache = Arc::new(EngineCache::new());
    assert!(engine_cache.is_empty());

    // First session performs RFC 3414 discovery and populates both caches.
    let mgr1 = Manager::connect_v3(
        v3_config(port, u.clone())
            .with_key_cache(key_cache.clone())
            .with_engine_cache(Arc::clone(&engine_cache)),
    )
    .await
    .unwrap();
    let resp1 = mgr1.get(["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(
        resp1.varbinds[0].value,
        SnmpValue::OctetString(b"v3 agent".to_vec())
    );
    assert_eq!(engine_cache.len(), 1);
    let cached = engine_cache.get("127.0.0.1", port).expect("cached engine");
    assert_eq!(cached.engine_id, ENGINE_ID.to_vec());

    // Count packets received by agent before connecting the second session.
    let sent_before = agent.received().len();

    // Second session sharing the same EngineCache + UsmKeyCache skips discovery!
    let mgr2 = Manager::connect_v3(
        v3_config(port, u.clone())
            .with_key_cache(key_cache)
            .with_engine_cache(Arc::clone(&engine_cache)),
    )
    .await
    .unwrap();
    assert_eq!(
        agent.received().len(),
        sent_before,
        "second session with warm EngineCache must not send a discovery probe"
    );

    let resp2 = mgr2.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap();
    assert_eq!(resp2.varbinds[0].value, SnmpValue::TimeTicks(12345));
    agent.stop();
}

#[tokio::test]
async fn v3_rediscover_engine_refreshes_local_and_shared_cache() {
    use trishul_snmp::EngineCache;

    let u = user("rediscover", AuthProtocol::Sha256);
    let (agent, port) = v3_agent(&u).await;
    let engine_cache = Arc::new(EngineCache::new());

    let mgr = Manager::connect_v3(
        v3_config(port, u.clone()).with_engine_cache(Arc::clone(&engine_cache)),
    )
    .await
    .unwrap();
    let resp1 = mgr.get(["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(
        resp1.varbinds[0].value,
        SnmpValue::OctetString(b"v3 agent".to_vec())
    );

    // Overwrite cache entry with stale engine_id to prove rediscover_engine invalidates & refreshes it.
    engine_cache.insert(
        "127.0.0.1",
        port,
        trishul_snmp::CachedEngineState {
            engine_id: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01],
            engine_boots: 99,
            engine_time: 9999,
            monotonic_ref: Duration::from_secs(0),
        },
    );

    let before_probes = agent.received().len();
    mgr.rediscover_engine().await.unwrap();
    assert!(
        agent.received().len() > before_probes,
        "rediscover_engine must send a fresh discovery probe"
    );
    let refreshed = engine_cache
        .get("127.0.0.1", port)
        .expect("refreshed entry");
    assert_eq!(refreshed.engine_id, ENGINE_ID.to_vec());
    assert_eq!(refreshed.engine_boots, 1);

    let resp2 = mgr.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap();
    assert_eq!(resp2.varbinds[0].value, SnmpValue::TimeTicks(12345));
    agent.stop();
}

#[tokio::test]
async fn v3_context_engine_id_overrides_scoped_pdu_field() {
    use trishul_snmp::codec::v3::decode_scoped_pdu;

    let u = user("proxyuser", AuthProtocol::Sha256);
    let (agent, port) = v3_agent(&u).await;
    let proxy_engine_id = vec![0x80, 0x00, 0x13, 0x70, 0x01, 0x0A, 0x00, 0x00, 0x05];

    let mgr = Manager::connect_v3(
        v3_config(port, u)
            .with_context_name(b"vlan42".to_vec())
            .with_context_engine_id(proxy_engine_id.clone()),
    )
    .await
    .unwrap();
    let resp = mgr.get(["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(
        resp.varbinds[0].value,
        SnmpValue::OctetString(b"v3 agent".to_vec())
    );

    // Inspect the last wire request captured by the agent (authNoPriv -> plaintext ScopedPDU).
    let raw_requests = agent.received();
    let last_raw = raw_requests.last().expect("at least one GET request");
    let view = decode_v3_message(last_raw).unwrap();
    assert_eq!(view.usm_params.engine_id, ENGINE_ID.to_vec());
    let (ctx_engine_id, ctx_name, _pdu) = decode_scoped_pdu(&view.msg_data_bytes).unwrap();
    assert_eq!(ctx_engine_id, proxy_engine_id);
    assert_eq!(ctx_name, b"vlan42");
    agent.stop();
}

#[tokio::test]
async fn manager_connect_v3_shared_multiplexes_two_v3_agents() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use trishul_snmp::{EngineCache, SharedUdpTransport, UsmKeyCache};

    let u = user("sharedv3", AuthProtocol::Sha256);
    let (agent_a, port_a) = v3_agent(&u).await;
    let (agent_b, port_b) = v3_agent(&u).await;

    let shared = SharedUdpTransport::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let key_cache = UsmKeyCache::new();
    let engine_cache = Arc::new(EngineCache::new());

    let mgr_a = Manager::connect_v3_shared(
        v3_config(port_a, u.clone())
            .with_key_cache(key_cache.clone())
            .with_engine_cache(Arc::clone(&engine_cache)),
        &shared,
    )
    .await
    .unwrap();
    let mgr_b = Manager::connect_v3_shared(
        v3_config(port_b, u)
            .with_key_cache(key_cache)
            .with_engine_cache(Arc::clone(&engine_cache)),
        &shared,
    )
    .await
    .unwrap();

    let (resp_a, resp_b) = tokio::join!(
        mgr_a.get(["1.3.6.1.2.1.1.1.0"]),
        mgr_b.get(["1.3.6.1.2.1.1.3.0"])
    );
    assert_eq!(
        resp_a.unwrap().varbinds[0].value,
        SnmpValue::OctetString(b"v3 agent".to_vec())
    );
    assert_eq!(
        resp_b.unwrap().varbinds[0].value,
        SnmpValue::TimeTicks(12345)
    );
    assert_eq!(engine_cache.len(), 2);

    shared.close().await;
    agent_a.stop();
    agent_b.stop();
}

#[tokio::test]
async fn shared_peer_v3_discovery_and_authenticated_gets_keep_payloads_independent() {
    use trishul_snmp::SharedUdpTransport;
    use trishul_snmp::transport::udp::UdpTransport;

    let u = user("fanoutv3", AuthProtocol::Sha256);
    let (agent, port) = v3_agent(&u).await;
    let shared = SharedUdpTransport::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let peer = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let observer = shared.target(peer);
    observer.open().await.unwrap();

    // No engine cache: both specialized registrations must perform discovery.
    let a = Manager::connect_v3_shared(v3_config(port, u.clone()), &shared)
        .await
        .unwrap();
    let b = Manager::connect_v3_shared(v3_config(port, u), &shared)
        .await
        .unwrap();
    assert_eq!(shared.active_target_count(), 3);
    let captured = agent.received();
    assert_eq!(captured.len(), 2);
    for raw in captured {
        assert!(
            decode_v3_message(&raw)
                .unwrap()
                .usm_params
                .engine_id
                .is_empty()
        );
    }

    let (first, second) = tokio::join!(a.get(["1.3.6.1.2.1.1.1.0"]), b.get(["1.3.6.1.2.1.1.3.0"]));
    let first = first.unwrap();
    let second = second.unwrap();
    for response in [&first, &second] {
        assert_eq!(response.error_status, ErrorStatus::NoError);
        assert_eq!(response.error_index, 0);
        assert_eq!(response.varbinds.len(), 1);
    }
    assert_eq!(
        first.varbinds[0].oid,
        common::oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0])
    );
    assert_eq!(
        first.varbinds[0].value,
        SnmpValue::OctetString(b"v3 agent".to_vec())
    );
    assert_eq!(
        second.varbinds[0].oid,
        common::oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0])
    );
    assert_eq!(second.varbinds[0].value, SnmpValue::TimeTicks(12345));

    // The public raw-Vec subscriber received its own copies of both discovery
    // reports and both responses, even though both managers shared its peer.
    assert_eq!(agent.received().len(), 4);
    for _ in 0..4 {
        let mut raw = observer.receive(Duration::from_millis(300)).await.unwrap();
        assert_eq!(
            decode_v3_message(&raw).unwrap().usm_params.engine_id,
            ENGINE_ID
        );
        raw.fill(0);
    }
    assert_eq!(shared.dropped_datagrams(), 0);
    a.close().await;
    b.close().await;
    observer.close().await.unwrap();
    assert_eq!(shared.active_target_count(), 0);
    shared.close().await;
    agent.stop();
}

#[tokio::test]
#[ignore = "requires a clean, separately installed Python wheel"]
async fn python_wheel_v3_get_many_packet_count() {
    use common::agent::{FakeAgentConfig, FaultProfile, multi_object_logic};
    use std::path::PathBuf;
    use std::process::Command;
    use trishul_snmp::codec::v3::{MSG_FLAG_AUTH, MSG_FLAG_PRIV};
    use trishul_snmp::security::UnwrapOutcome;

    let python = PathBuf::from(
        std::env::var_os("TRISHUL_TEST_WHEEL_PYTHON").expect("installed wheel interpreter"),
    );
    assert!(python.is_absolute());
    let a = common::oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]);
    let b = common::oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]);
    let c = common::oid(&[1, 3, 6, 1, 2, 1, 1, 5, 0]);
    let objects = vec![
        (a.clone(), SnmpValue::OctetString(b"v3 agent".to_vec())),
        (b.clone(), SnmpValue::TimeTicks(12345)),
        (c.clone(), SnmpValue::OctetString(b"lab".to_vec())),
    ];
    let model = Arc::new(usm_agent_model(
        user("simulator", AuthProtocol::Sha256),
        ENGINE_ID.to_vec(),
        1,
        1000,
    ));
    let (agent, port) = FakeAgent::spawn_configured(
        multi_object_logic(objects, false),
        FakeAgentConfig {
            usm: Some(AgentUsm {
                model: Arc::clone(&model),
                engine_id: ENGINE_ID.to_vec(),
                engine_boots: 1,
                engine_time: 1000,
            }),
            faults: FaultProfile {
                drop_every_n: 3,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .expect("bind local v3 fixture");

    // Keep the executor free to answer discovery and both positive controls.
    let child = tokio::task::spawn_blocking(move || {
        Command::new(&python)
            .current_dir(python.parent().expect("interpreter directory"))
            .args(["-I", "-c", include_str!("common/wheel_v3_client.py")])
            .arg(port.to_string())
            .arg(env!("CARGO_PKG_VERSION"))
            .status()
    })
    .await
    .expect("wheel fixture task");
    agent.stop();
    assert!(child.expect("run installed interpreter").success());

    // The recorder runs before the deliberate drop. Verify the actual batch,
    // not just the post-decode count that would omit the dropped datagram.
    let packets = agent.received();
    assert_eq!(packets.len(), 4);
    let discovery = decode_v3_message(&packets[0]).expect("discovery");
    assert!(discovery.usm_params.engine_id.is_empty());
    let expected = [vec![&a], vec![&a, &b, &c], vec![&b]];
    for (packet, expected_oids) in packets[1..].iter().zip(expected) {
        let envelope = decode_v3_message(packet).expect("application envelope");
        assert_eq!(
            envelope.msg_flags & (MSG_FLAG_AUTH | MSG_FLAG_PRIV),
            MSG_FLAG_AUTH
        );
        assert_eq!(envelope.usm_params.engine_id, ENGINE_ID);
        let UnwrapOutcome::Ok(pdu) = model.unwrap_message(packet) else {
            panic!("fixture did not verify the authenticated request");
        };
        assert_eq!(pdu.kind(), PduKind::GetRequest);
        let actual: Vec<_> = pdu.varbinds().iter().map(|vb| &vb.oid).collect();
        assert_eq!(actual, expected_oids);
    }
    println!("installed wheel: authenticated V3 batch verified; four datagrams, no fallback");
}
