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
    let err = run_isolated("listener", || -> Result<u32, Error> { panic!("boom") }).unwrap_err();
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
