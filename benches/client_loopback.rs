use criterion::{Criterion, Throughput, criterion_group, criterion_main};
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

const FLEET_OID: &str = "1.3.6.1.2.1.1.3.0";
const SECOND_OID: &str = "1.3.6.1.4.1.99999.1.1.0";

#[derive(Clone, Copy)]
enum FleetDispatch {
    Generic,
    Production,
}

async fn connect_fleet_target(
    dispatch: FleetDispatch,
    shared: &Arc<SharedUdpTransport>,
    peer: SocketAddr,
) -> Manager {
    let timeout = Duration::from_secs(2);
    match dispatch {
        FleetDispatch::Generic => {
            let transport: Arc<dyn UdpTransport> = Arc::new(shared.target(peer));
            transport.open().await.unwrap();
            let security = Arc::new(SecurityModel::Community(
                CommunityModel::new(b"public".to_vec(), SnmpVersion::V2c).unwrap(),
            ));
            let dispatcher = RequestDispatcher::new(
                Arc::clone(&transport),
                Arc::clone(&security),
                timeout,
                0,
                Arc::new(SystemRng),
            )
            .unwrap();
            #[cfg(feature = "mib")]
            let session = SnmpSession::from_parts(security, transport, dispatcher, None);
            #[cfg(not(feature = "mib"))]
            let session = SnmpSession::from_parts(security, transport, dispatcher);
            Manager::from_session(session, SnmpVersion::V2c)
        }
        FleetDispatch::Production => Manager::connect_v2c_shared(
            V2cConfig::new("127.0.0.1", "public")
                .with_port(peer.port())
                .with_timeout(timeout)
                .with_retries(0),
            shared,
        )
        .await
        .unwrap(),
    }
}

struct FleetTarget {
    manager: Arc<Manager>,
    request_oid: &'static str,
    expected_oid: Oid,
    expected_ticks: u32,
}

struct FleetFixture {
    shared: Arc<SharedUdpTransport>,
    targets: Vec<FleetTarget>,
    responders: Vec<Arc<SnmpResponder>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl FleetFixture {
    async fn new(dispatch: FleetDispatch, same_peer: bool) -> Self {
        let shared = SharedUdpTransport::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let mut fixture = Self {
            shared,
            targets: Vec::new(),
            responders: Vec::new(),
            tasks: Vec::new(),
        };
        let responder_count = if same_peer { 1 } else { 16 };
        for idx in 0..responder_count {
            let mut requests = vec![(FLEET_OID, 100 + idx)];
            if same_peer {
                requests.push((SECOND_OID, 101));
            }
            let objects = requests
                .iter()
                .map(|(oid, ticks)| {
                    (
                        Target::Numeric(Oid::parse(oid).unwrap()),
                        ObjectValue::Static(SnmpValue::TimeTicks(*ticks)),
                    )
                })
                .collect();
            let responder = Arc::new(
                SnmpResponder::bind(ResponderConfig::in_memory("127.0.0.1", 0, objects))
                    .await
                    .unwrap(),
            );
            let peer = responder.local_addr();
            let resp_clone = Arc::clone(&responder);
            fixture.tasks.push(tokio::spawn(async move {
                let _ = resp_clone.serve_forever().await;
            }));
            fixture.responders.push(responder);
            for (request_oid, expected_ticks) in requests {
                let manager = Arc::new(connect_fleet_target(dispatch, &fixture.shared, peer).await);
                fixture.targets.push(FleetTarget {
                    manager,
                    request_oid,
                    expected_oid: Oid::parse(request_oid).unwrap(),
                    expected_ticks,
                });
            }
        }
        assert_eq!(fixture.shared.active_target_count(), fixture.targets.len());
        fixture
    }

    /// Validate the entire batch, including on every measured iteration.
    /// Both dispatch paths perform the identical request and validation work.
    async fn round(&self) {
        let mut set = JoinSet::new();
        for (idx, target) in self.targets.iter().enumerate() {
            let manager = Arc::clone(&target.manager);
            let oid = target.request_oid;
            set.spawn(async move { (idx, manager.get([oid]).await.unwrap()) });
        }
        let mut seen = 0u32;
        while let Some(result) = set.join_next().await {
            let (idx, response) = result.unwrap();
            let bit = 1 << idx;
            assert_eq!(seen & bit, 0, "duplicate fleet result");
            seen |= bit;
            let target = &self.targets[idx];
            assert_eq!(response.error_status.as_raw(), 0);
            assert_eq!(response.error_index, 0);
            assert_eq!(response.varbinds.len(), 1);
            let vb = &response.varbinds[0];
            assert_eq!(vb.oid, target.expected_oid);
            assert_eq!(vb.value, SnmpValue::TimeTicks(target.expected_ticks));
            black_box(response);
        }
        assert_eq!(seen, (1u32 << self.targets.len()) - 1);
    }

    async fn close(self) {
        assert_eq!(self.shared.dropped_datagrams(), 0);
        for target in &self.targets {
            target.manager.close().await;
        }
        assert_eq!(self.shared.active_target_count(), 0);
        self.shared.close().await;
        for responder in self.responders {
            responder.close();
        }
        for task in self.tasks {
            task.abort();
            let _ = task.await;
        }
    }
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

    // 2. SharedUdpTransport: distinguish the generic control from production.
    // Both variants use a fresh shared socket; registering both on the same
    // socket would double the receive fan-out and invalidate the comparison.
    let mut group = c.benchmark_group("client_loopback/v2c_fleet_16_shared_udp");
    group.throughput(Throughput::Elements(16));
    for (name, dispatch) in [
        ("generic", FleetDispatch::Generic),
        ("production", FleetDispatch::Production),
    ] {
        // Confirm two sessions on the same peer correctly correlate distinct
        // OIDs, independently of the distinct-peer throughput measurement.
        rt.block_on(async {
            let same_peer = FleetFixture::new(dispatch, true).await;
            same_peer.round().await;
            same_peer.close().await;
        });

        let fixture = rt.block_on(FleetFixture::new(dispatch, false));
        // One complete verified concurrent round before Criterion starts.
        rt.block_on(fixture.round());
        group.bench_function(name, |b| {
            b.to_async(&rt).iter(|| fixture.round());
        });
        rt.block_on(fixture.close());
    }
    group.finish();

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
