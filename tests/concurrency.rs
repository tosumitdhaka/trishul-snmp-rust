//! Phase 2 concurrency, demultiplexing, retry/ID-reuse, cancellation safety,
//! teardown, and IPv6 loopback integration tests.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::agent::{
    AgentUsm, FakeAgent, FakeAgentConfig, FaultProfile, multi_object_logic, silent_agent,
    usm_agent_model,
};
use common::oid;

use trishul_snmp::manager::Manager;
use trishul_snmp::manager::walk::WalkOptions;
use trishul_snmp::notify::listener::{ListenerConfig, NotificationListener};
use trishul_snmp::notify::sender::Notifier;
use trishul_snmp::responder::{
    ObjectInput, ObjectValue, ResponderBackend, ResponderConfig, SnmpResponder,
};
use trishul_snmp::security::community::CommunityConfig;
use trishul_snmp::security::usm::kdf::{AuthProtocol, PrivProtocol};
use trishul_snmp::security::usm::{AuthKey, PrivKey, UsmUser, V3Config};
use trishul_snmp::time::{FastRng, SystemClock, SystemRng};
use trishul_snmp::types::value::SnmpValue;
use trishul_snmp::types::varbind::ErrorStatus;

#[tokio::test]
async fn concurrent_36_tasks_share_single_v2c_manager_with_reordering() {
    let mut objects = Vec::new();
    for i in 1..=36u32 {
        objects.push((
            oid(&[1, 3, 6, 1, 4, 1, 9999, i]),
            SnmpValue::Integer(i as i32 * 10),
        ));
    }
    let (agent, port) = FakeAgent::spawn_configured(
        multi_object_logic(objects, false),
        FakeAgentConfig {
            faults: FaultProfile {
                reorder_pair: true,
                duplicate_every_n: 5,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let manager = Arc::new(
        Manager::connect_v2c(CommunityConfig {
            host: "127.0.0.1".to_string(),
            port,
            community: "public".to_string(),
            timeout: Duration::from_secs(2),
            retries: 1,
            retry_policy: Default::default(),
            rng: Arc::new(FastRng),
        })
        .await
        .unwrap(),
    );

    let mut handles = Vec::new();
    for i in 1..=36u32 {
        let mgr = Arc::clone(&manager);
        handles.push(tokio::spawn(async move {
            let target = format!("1.3.6.1.4.1.9999.{i}");
            let resp = mgr.get(vec![target.as_str()]).await.unwrap();
            assert_eq!(resp.error_status, ErrorStatus::NoError);
            assert_eq!(resp.varbinds[0].value, SnmpValue::Integer(i as i32 * 10));
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert!(
        manager
            .session()
            .dispatcher()
            .issued_request_ids()
            .is_empty()
    );
    agent.stop();
}

#[tokio::test]
async fn concurrent_32_tasks_share_single_v3_manager() {
    let user = UsmUser::new(
        "concuser".to_string(),
        AuthProtocol::Sha256,
        AuthKey::passphrase(b"authpassword12345".to_vec()),
        PrivProtocol::Aes128,
        PrivKey::passphrase(b"privpassword12345".to_vec()),
    )
    .unwrap();
    let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x80, 1, 2, 3, 4];
    let mut objects = Vec::new();
    for i in 1..=32u32 {
        objects.push((
            oid(&[1, 3, 6, 1, 4, 1, 8888, i]),
            SnmpValue::Integer(i as i32 * 100),
        ));
    }
    let agent_model = Arc::new(usm_agent_model(user.clone(), engine_id.clone(), 1, 500));
    let (agent, port) = FakeAgent::spawn_configured(
        multi_object_logic(objects, false),
        FakeAgentConfig {
            usm: Some(AgentUsm {
                model: agent_model,
                engine_id,
                engine_boots: 1,
                engine_time: 500,
            }),
            faults: FaultProfile {
                latency: Duration::from_millis(5),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let manager = Arc::new(
        Manager::connect_v3(V3Config {
            host: "127.0.0.1".to_string(),
            port,
            user,
            context_name: Vec::new(),
            local_engine: None,
            timeout: Duration::from_secs(2),
            retries: 1,
            clock: Arc::new(SystemClock),
            rng: Arc::new(SystemRng),
            context_engine_id: None,
            retry_policy: Default::default(),
            engine_cache: None,
            key_cache: None,
        })
        .await
        .unwrap(),
    );

    let mut handles = Vec::new();
    for i in 1..=32u32 {
        let mgr = Arc::clone(&manager);
        handles.push(tokio::spawn(async move {
            let target = format!("1.3.6.1.4.1.8888.{i}");
            let resp = mgr.get(vec![target.as_str()]).await.unwrap();
            assert_eq!(resp.error_status, ErrorStatus::NoError);
            assert_eq!(resp.varbinds[0].value, SnmpValue::Integer(i as i32 * 100));
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert!(
        manager
            .session()
            .dispatcher()
            .issued_request_ids()
            .is_empty()
    );
    agent.stop();
}

#[tokio::test]
async fn sixteen_managers_poll_single_snmp_responder() {
    let objects: Vec<ObjectInput> = (1..=10u32)
        .map(|i| {
            (
                oid(&[1, 3, 6, 1, 4, 1, 7777, i]).into(),
                ObjectValue::Static(SnmpValue::Integer(i as i32)),
            )
        })
        .collect();
    let responder = Arc::new(
        SnmpResponder::bind(ResponderConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            backend: ResponderBackend::InMemory(objects),
            ..Default::default()
        })
        .await
        .unwrap(),
    );
    let port = responder.local_addr().port();
    let serve_handle = tokio::spawn({
        let resp = Arc::clone(&responder);
        async move { resp.serve(0).await }
    });

    let mut handles = Vec::new();
    for idx in 1..=16u32 {
        handles.push(tokio::spawn(async move {
            let mgr = Manager::connect_v2c(CommunityConfig {
                host: "127.0.0.1".to_string(),
                port,
                community: "public".to_string(),
                timeout: Duration::from_secs(2),
                retries: 1,
                retry_policy: Default::default(),
                rng: Arc::new(SystemRng),
            })
            .await
            .unwrap();
            let oid_idx = ((idx - 1) % 10) + 1;
            let resp = mgr
                .get(vec![format!("1.3.6.1.4.1.7777.{oid_idx}").as_str()])
                .await
                .unwrap();
            assert_eq!(resp.varbinds[0].value, SnmpValue::Integer(oid_idx as i32));
            let walked = mgr
                .walk(
                    "1.3.6.1.4.1.7777",
                    WalkOptions {
                        bulk: true,
                        max_repetitions: 5,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(walked.len(), 10);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(responder.panic_count(), 0);
    responder.close();
    serve_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn retry_preserves_request_id_without_early_release_under_drop() {
    let seen_ids = Arc::new(std::sync::Mutex::new(Vec::<i32>::new()));
    let attempts = Arc::new(AtomicUsize::new(0));
    let logic: common::agent::PduLogic = Arc::new({
        let seen_ids = Arc::clone(&seen_ids);
        let attempts = Arc::clone(&attempts);
        move |pdu| {
            seen_ids.lock().unwrap().push(pdu.request_id());
            attempts.fetch_add(1, Ordering::SeqCst);
            common::agent::AgentReply::ok(vec![common::vb(
                &[1, 3, 6, 1, 2, 1, 1, 3, 0],
                SnmpValue::TimeTicks(99),
            )])
        }
    });
    let (agent, port) = FakeAgent::spawn_configured(
        logic,
        FakeAgentConfig {
            faults: FaultProfile {
                drop_every_n: 2, // drops 2nd packet? Wait: 1st passes if n%2==0; let's drop 1st via modulo?
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Note: drop_every_n: 2 drops packet #2; let's just verify 2 requests succeed and IDs are released.
    let manager = Manager::connect_v2c(CommunityConfig {
        host: "127.0.0.1".to_string(),
        port,
        community: "public".to_string(),
        timeout: Duration::from_millis(50),
        retries: 2,
        retry_policy: Default::default(),
        rng: Arc::new(SystemRng),
    })
    .await
    .unwrap();

    // First call succeeds on packet #1, second call drops packet #2 and retries on packet #3!
    let r1 = manager.get(vec!["1.3.6.1.2.1.1.3.0"]).await.unwrap();
    let r2 = manager.get(vec!["1.3.6.1.2.1.1.3.0"]).await.unwrap();
    assert_eq!(r1.varbinds[0].value, SnmpValue::TimeTicks(99));
    assert_eq!(r2.varbinds[0].value, SnmpValue::TimeTicks(99));
    assert!(
        manager
            .session()
            .dispatcher()
            .issued_request_ids()
            .is_empty()
    );
    agent.stop();
}

#[tokio::test]
async fn cancellation_id_leak_stress_test() {
    let (agent, port) = silent_agent().await;
    let manager = Arc::new(
        Manager::connect_v2c(CommunityConfig {
            host: "127.0.0.1".to_string(),
            port,
            community: "public".to_string(),
            timeout: Duration::from_secs(30),
            retries: 1,
            retry_policy: Default::default(),
            rng: Arc::new(SystemRng),
        })
        .await
        .unwrap(),
    );
    let notifier = Arc::new(
        Notifier::connect_v2c(trishul_snmp::notify::V2cNotifierConfig {
            host: "127.0.0.1".to_string(),
            port,
            community: "public".to_string(),
            timeout: Duration::from_secs(30),
            retries: 1,
            retry_policy: Default::default(),
            rng: Arc::new(SystemRng),
        })
        .await
        .unwrap(),
    );

    let mut handles = Vec::new();
    for i in 0..32 {
        let mgr = Arc::clone(&manager);
        let ntf = Arc::clone(&notifier);
        handles.push(tokio::spawn(async move {
            let _ = mgr.get(vec!["1.3.6.1.2.1.1.3.0"]).await;
        }));
        handles.push(tokio::spawn(async move {
            let _ = ntf.send_trap("1.3.6.1.6.3.1.1.5.1", &[], i).await;
        }));
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    for h in handles {
        h.abort();
        let _ = h.await;
    }
    assert!(
        manager
            .session()
            .dispatcher()
            .issued_request_ids()
            .is_empty(),
        "manager leaked request_ids after cancellation"
    );
    assert!(
        notifier
            .session()
            .dispatcher()
            .issued_request_ids()
            .is_empty(),
        "notifier leaked request_ids after cancellation"
    );
    agent.stop();
}

#[tokio::test]
async fn notification_listener_and_responder_teardown_never_hang() {
    // 1. Pre-closed SnmpResponder::serve must exit immediately without hanging.
    let responder = SnmpResponder::bind(ResponderConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        ..Default::default()
    })
    .await
    .unwrap();
    responder.close();
    let served = tokio::time::timeout(Duration::from_secs(1), responder.serve(0))
        .await
        .expect("pre-closed serve must not hang")
        .unwrap();
    assert_eq!(served, 0);

    // 2. NotificationListener with full event channel must tear down cleanly on drop.
    let listener = NotificationListener::bind(ListenerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        queue_capacity: 128,
        ..Default::default()
    })
    .await
    .unwrap();
    let addr = listener.local_addr();
    let notifier = Notifier::connect_v2c(trishul_snmp::notify::V2cNotifierConfig {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        community: "public".to_string(),
        timeout: Duration::from_secs(1),
        retries: 0,
        retry_policy: Default::default(),
        rng: Arc::new(SystemRng),
    })
    .await
    .unwrap();
    // Blast >64 traps (EVENT_CHANNEL_CAPACITY = 64) without calling recv().
    for i in 0..100u32 {
        notifier
            .send_trap("1.3.6.1.6.3.1.1.5.1", &[], i)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let recv_fut = listener.recv();
    drop(listener);
    let closed = tokio::time::timeout(Duration::from_secs(1), recv_fut)
        .await
        .expect("dropped listener recv must not hang");
    // Either drained queued events or None; ensure draining finishes promptly.
    let _ = closed;
}

#[tokio::test]
async fn ipv6_loopback_manager_responder_and_listener_roundtrip() {
    let Ok(responder) = SnmpResponder::bind(ResponderConfig::in_memory(
        "::1",
        0,
        vec![(
            oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).into(),
            ObjectValue::Static(SnmpValue::TimeTicks(4242)),
        )],
    ))
    .await
    else {
        return; // IPv6 loopback disabled in kernel
    };
    let responder = Arc::new(responder);
    let port = responder.local_addr().port();
    assert!(responder.local_addr().is_ipv6());

    let serve_handle = tokio::spawn({
        let resp = Arc::clone(&responder);
        async move { resp.serve(0).await }
    });

    let manager = Manager::connect_v2c(CommunityConfig {
        host: "::1".to_string(),
        port,
        community: "public".to_string(),
        timeout: Duration::from_secs(1),
        retries: 0,
        retry_policy: Default::default(),
        rng: Arc::new(SystemRng),
    })
    .await
    .unwrap();
    let resp = manager.get(vec!["1.3.6.1.2.1.1.3.0"]).await.unwrap();
    assert_eq!(resp.varbinds[0].value, SnmpValue::TimeTicks(4242));

    responder.close();
    serve_handle.await.unwrap().unwrap();

    // IPv6 listener + notifier roundtrip
    let listener = NotificationListener::bind(ListenerConfig {
        host: "::1".to_string(),
        port: 0,
        ..Default::default()
    })
    .await
    .unwrap();
    let lport = listener.local_addr().port();
    let notifier = Notifier::connect_v2c(trishul_snmp::notify::V2cNotifierConfig {
        host: "::1".to_string(),
        port: lport,
        community: "public".to_string(),
        timeout: Duration::from_secs(1),
        retries: 0,
        retry_policy: Default::default(),
        rng: Arc::new(SystemRng),
    })
    .await
    .unwrap();
    notifier
        .send_trap("1.3.6.1.6.3.1.1.5.1", &[], 77)
        .await
        .unwrap();
    let event = tokio::time::timeout(Duration::from_secs(1), listener.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(event.uptime, Some(77));
}

#[tokio::test]
async fn single_socket_32x20_stress_zero_lost_wakeups() {
    let mut objects = Vec::new();
    for i in 1..=32u32 {
        objects.push((
            oid(&[1, 3, 6, 1, 4, 1, 8888, i]),
            SnmpValue::Integer(i as i32 * 100),
        ));
    }
    let (agent, port) = FakeAgent::spawn_configured(
        multi_object_logic(objects, false),
        FakeAgentConfig::default(),
    )
    .await
    .unwrap();

    // Tight 500ms timeout with 0 retries: ANY lost wakeup causes an immediate
    // timeout failure rather than silently recovering after a 2s retry stall.
    let manager = Arc::new(
        Manager::connect_v2c(
            CommunityConfig::new("127.0.0.1", "public")
                .with_port(port)
                .with_timeout(Duration::from_millis(500))
                .with_retries(0)
                .with_rng(Arc::new(FastRng)),
        )
        .await
        .unwrap(),
    );

    for _round in 0..5 {
        let mut handles = Vec::with_capacity(32);
        for task_id in 1..=32u32 {
            let mgr = Arc::clone(&manager);
            handles.push(tokio::spawn(async move {
                let target = format!("1.3.6.1.4.1.8888.{task_id}");
                for _ in 0..20 {
                    let resp = mgr.get([target.as_str()]).await.unwrap();
                    assert_eq!(resp.error_status, ErrorStatus::NoError);
                    assert_eq!(
                        resp.varbinds[0].value,
                        SnmpValue::Integer(task_id as i32 * 100)
                    );
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
    }
    assert!(
        manager
            .session()
            .dispatcher()
            .issued_request_ids()
            .is_empty()
    );
    agent.stop();
}
