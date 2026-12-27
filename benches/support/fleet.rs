use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use trishul_snmp::codec::message::SnmpVersion;
use trishul_snmp::responder::{ObjectValue, ResponderConfig, SnmpResponder};
use trishul_snmp::security::SecurityModel;
use trishul_snmp::security::community::CommunityModel;
use trishul_snmp::session::SnmpSession;
use trishul_snmp::time::SystemRng;
use trishul_snmp::transport::dispatcher::RequestDispatcher;
use trishul_snmp::transport::shared::SharedUdpTransport;
use trishul_snmp::transport::udp::UdpTransport;
use trishul_snmp::{Manager, Oid, SnmpValue, Target, V2cConfig};

const FLEET_OID: &str = "1.3.6.1.2.1.1.3.0";
const SECOND_OID: &str = "1.3.6.1.4.1.99999.1.1.0";

#[derive(Clone, Copy)]
pub enum FleetDispatch {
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

pub struct FleetFixture {
    shared: Arc<SharedUdpTransport>,
    targets: Vec<FleetTarget>,
    responders: Vec<Arc<SnmpResponder>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl FleetFixture {
    pub async fn new(dispatch: FleetDispatch, peers: u32, same_peer: bool) -> Self {
        assert!((1..=16).contains(&peers));
        assert!(!same_peer || peers == 1);
        let shared = SharedUdpTransport::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let mut fixture = Self {
            shared,
            targets: Vec::new(),
            responders: Vec::new(),
            tasks: Vec::new(),
        };
        for idx in 0..peers {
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

    /// Each batch has exactly `concurrency` requests, spread round-robin.
    /// For the separate latency probe, time only the awaited client GET.
    pub async fn round<const TIMED: bool>(&self, concurrency: usize, samples: &mut Vec<u64>) {
        assert!((self.targets.len()..=32).contains(&concurrency));
        let mut set = JoinSet::new();
        for request in 0..concurrency {
            let target = &self.targets[request % self.targets.len()];
            let manager = Arc::clone(&target.manager);
            let oid = target.request_oid;
            set.spawn(async move {
                let start = TIMED.then(Instant::now);
                let response = manager.get([oid]).await.unwrap();
                let elapsed = start.map(|t| t.elapsed().as_nanos() as u64);
                (request, response, elapsed)
            });
        }
        let mut seen = 0u64;
        while let Some(result) = set.join_next().await {
            let (request, response, elapsed) = result.unwrap();
            let bit = 1u64 << request;
            assert_eq!(seen & bit, 0, "duplicate fleet result");
            seen |= bit;
            let target = &self.targets[request % self.targets.len()];
            assert_eq!(response.error_status.as_raw(), 0);
            assert_eq!(response.error_index, 0);
            assert_eq!(response.varbinds.len(), 1);
            let vb = &response.varbinds[0];
            assert_eq!(vb.oid, target.expected_oid);
            assert_eq!(vb.value, SnmpValue::TimeTicks(target.expected_ticks));
            if let Some(ns) = elapsed {
                samples.push(ns);
            }
            black_box(response);
        }
        assert_eq!(seen, (1u64 << concurrency) - 1);
    }

    pub fn dropped_datagrams(&self) -> u64 {
        self.shared.dropped_datagrams()
    }

    pub async fn close(self) {
        assert_eq!(self.dropped_datagrams(), 0);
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
