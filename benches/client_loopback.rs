use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;
use trishul_snmp::codec::message::SnmpVersion;
use trishul_snmp::responder::{ObjectInput, ObjectValue, ResponderConfig, SnmpResponder};
use trishul_snmp::security::SecurityModel;
use trishul_snmp::security::community::CommunityModel;
use trishul_snmp::session::SnmpSession;
use trishul_snmp::time::SystemRng;
use trishul_snmp::transport::dispatcher::RequestDispatcher;
use trishul_snmp::transport::shared::SharedUdpTransport;
use trishul_snmp::transport::udp::UdpTransport;
use trishul_snmp::{Manager, Oid, SnmpValue, Target, V2cConfig, WalkOptions};

#[cfg(feature = "v3")]
use trishul_snmp::{
    AuthKey, AuthProtocol, PrivKey, PrivProtocol, UsmLocalEngine, UsmUser, V3Config,
};

fn make_200_subtree_objects() -> Vec<ObjectInput> {
    let mut objects = Vec::with_capacity(301);
    objects.push((
        Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap()),
        ObjectValue::Static(SnmpValue::TimeTicks(42)),
    ));
    for i in 1u32..=200 {
        let oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1, 1, i]).unwrap();
        let val = match i % 5 {
            1 => SnmpValue::OctetString(format!("iface-{i}").into_bytes()),
            2 => SnmpValue::Integer(i as i32),
            3 => SnmpValue::Counter32(1_000 + i),
            4 => SnmpValue::Gauge32(500 + i),
            _ => SnmpValue::TimeTicks(i * 100),
        };
        objects.push((Target::Numeric(oid), ObjectValue::Static(val)));
    }
    for i in 1u32..=100 {
        let oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 2, 1, i]).unwrap();
        objects.push((
            Target::Numeric(oid),
            ObjectValue::Static(SnmpValue::Integer(i as i32)),
        ));
    }
    objects
}

fn bench_client_loopback(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();

    // 1. Single v2c SnmpResponder for GET, walk (200 OIDs), bulkwalk (200 OIDs), concurrent GET
    let (manager, responder, task) = rt.block_on(async {
        let responder = Arc::new(
            SnmpResponder::bind(ResponderConfig::in_memory(
                "127.0.0.1",
                0,
                make_200_subtree_objects(),
            ))
            .await
            .unwrap(),
        );
        let port = responder.local_addr().port();
        let resp_clone = Arc::clone(&responder);
        let task = tokio::spawn(async move {
            let _ = resp_clone.serve_forever().await;
        });
        let manager = Arc::new(
            Manager::connect_v2c(V2cConfig::new("127.0.0.1", "public").with_port(port))
                .await
                .unwrap(),
        );
        // Warmup
        let _ = manager.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap();
        (manager, responder, task)
    });

    c.bench_function("client_loopback/v2c_get", |b| {
        b.to_async(&rt).iter(|| async {
            black_box(manager.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap());
        });
    });

    c.bench_function("client_loopback/v2c_walk_200", |b| {
        let opts = WalkOptions::default().with_bulk(false);
        b.to_async(&rt).iter(|| async {
            let rows = manager.walk("1.3.6.1.4.1.99999.1.1", opts).await.unwrap();
            debug_assert_eq!(rows.len(), 200);
            black_box(rows);
        });
    });

    c.bench_function("client_loopback/v2c_bulkwalk_200", |b| {
        let opts = WalkOptions::default()
            .with_bulk(true)
            .with_max_repetitions(25);
        b.to_async(&rt).iter(|| async {
            let rows = manager
                .bulkwalk("1.3.6.1.4.1.99999.1.1", opts)
                .await
                .unwrap();
            debug_assert_eq!(rows.len(), 200);
            black_box(rows);
        });
    });

    c.bench_function("client_loopback/v2c_concurrent_16_get", |b| {
        b.to_async(&rt).iter(|| async {
            let mut set = JoinSet::new();
            for _ in 0..16 {
                let mgr = Arc::clone(&manager);
                set.spawn(async move { mgr.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap() });
            }
            while let Some(res) = set.join_next().await {
                black_box(res.unwrap());
            }
        });
    });

    c.bench_function("client_loopback/v2c_concurrent_32_get", |b| {
        b.to_async(&rt).iter(|| async {
            let mut set = JoinSet::new();
            for _ in 0..32 {
                let mgr = Arc::clone(&manager);
                set.spawn(async move { mgr.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap() });
            }
            while let Some(res) = set.join_next().await {
                black_box(res.unwrap());
            }
        });
    });

    responder.close();
    task.abort();

    // 2. SharedUdpTransport 16-target concurrent fleet polling over 1 socket
    let (shared, fleet_managers, fleet_responders, fleet_tasks) = rt.block_on(async {
        let shared = SharedUdpTransport::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let mut managers = Vec::with_capacity(16);
        let mut responders = Vec::with_capacity(16);
        let mut tasks = Vec::with_capacity(16);
        let oid = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap();

        for idx in 0u32..16 {
            let resp = Arc::new(
                SnmpResponder::bind(ResponderConfig::in_memory(
                    "127.0.0.1",
                    0,
                    vec![(
                        Target::Numeric(oid.clone()),
                        ObjectValue::Static(SnmpValue::TimeTicks(100 + idx)),
                    )],
                ))
                .await
                .unwrap(),
            );
            let peer = resp.local_addr();
            let resp_clone = Arc::clone(&resp);
            let t = tokio::spawn(async move {
                let _ = resp_clone.serve_forever().await;
            });
            let target_transport: Arc<dyn UdpTransport> = Arc::new(shared.target(peer));
            target_transport.open().await.unwrap();
            let security = Arc::new(SecurityModel::Community(
                CommunityModel::new(b"public".to_vec(), SnmpVersion::V2c).unwrap(),
            ));
            let dispatcher = RequestDispatcher::new(
                Arc::clone(&target_transport),
                Arc::clone(&security),
                Duration::from_secs(2),
                0,
                Arc::new(SystemRng),
            )
            .unwrap();
            #[cfg(feature = "mib")]
            let session = SnmpSession::from_parts(security, target_transport, dispatcher, None);
            #[cfg(not(feature = "mib"))]
            let session = SnmpSession::from_parts(security, target_transport, dispatcher);
            let mgr = Arc::new(Manager::from_session(session, SnmpVersion::V2c));
            let _ = mgr.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap();
            managers.push(mgr);
            responders.push(resp);
            tasks.push(t);
        }
        (shared, managers, responders, tasks)
    });

    c.bench_function("client_loopback/v2c_fleet_16_shared_udp", |b| {
        b.to_async(&rt).iter(|| async {
            let mut set = JoinSet::new();
            for mgr in &fleet_managers {
                let mgr = Arc::clone(mgr);
                set.spawn(async move { mgr.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap() });
            }
            while let Some(res) = set.join_next().await {
                black_box(res.unwrap());
            }
        });
    });

    rt.block_on(shared.close());
    for resp in fleet_responders {
        resp.close();
    }
    for t in fleet_tasks {
        t.abort();
    }

    // 3. v3 authPriv (SHA-256 + AES-128) warm GET & 200-OID bulkwalk
    #[cfg(feature = "v3")]
    {
        let (v3_manager, v3_responder, v3_task) = rt.block_on(async {
            let user = UsmUser::auth_priv(
                "benchuser",
                AuthProtocol::Sha256,
                AuthKey::passphrase(b"authpass12345678"),
                PrivProtocol::Aes128,
                PrivKey::passphrase(b"privpass12345678"),
            )
            .unwrap();
            let local_engine = UsmLocalEngine {
                engine_id: b"\x80\x00\x1f\x88\x80\x01\x02\x03\x04\x05\x06\x07".to_vec(),
                engine_boots: 1,
                engine_time: 1000,
            };
            let resp = Arc::new(
                SnmpResponder::bind(
                    ResponderConfig::in_memory("127.0.0.1", 0, make_200_subtree_objects())
                        .with_v3(user.clone(), local_engine),
                )
                .await
                .unwrap(),
            );
            let port = resp.local_addr().port();
            let resp_clone = Arc::clone(&resp);
            let t = tokio::spawn(async move {
                let _ = resp_clone.serve_forever().await;
            });
            let mgr = Manager::connect_v3(V3Config::new("127.0.0.1", user).with_port(port))
                .await
                .unwrap();
            // Warmup discovery + KDF cache
            let _ = mgr.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap();
            (mgr, resp, t)
        });

        c.bench_function("client_loopback/v3_authpriv_get", |b| {
            b.to_async(&rt).iter(|| async {
                black_box(v3_manager.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap());
            });
        });

        c.bench_function("client_loopback/v3_authpriv_bulkwalk_200", |b| {
            let opts = WalkOptions::default()
                .with_bulk(true)
                .with_max_repetitions(25);
            b.to_async(&rt).iter(|| async {
                let rows = v3_manager
                    .bulkwalk("1.3.6.1.4.1.99999.1.1", opts)
                    .await
                    .unwrap();
                debug_assert_eq!(rows.len(), 200);
                black_box(rows);
            });
        });

        v3_responder.close();
        v3_task.abort();
    }
}

criterion_group!(benches, bench_client_loopback);
criterion_main!(benches);
