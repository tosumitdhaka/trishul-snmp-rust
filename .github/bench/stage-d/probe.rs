// Linux benchmark-support executable, installed only into an isolated evidence checkout.
// counter.rs is plain for timing, or a calibrated Rust System allocator wrapper for counting.
mod counter;
#[path = "../benches/support/usm_fixture.rs"]
mod fixture;

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};
use trishul_snmp::responder::ObjectValue;
use trishul_snmp::{EngineCache, ErrorStatus, Manager, Oid, ResponderConfig, Response, SnmpResponder, SnmpValue, Target, UsmKeyCache, UsmLocalEngine, V3Config};

struct Samples { ns: Vec<u64>, calls: u64, bytes: u64 }
impl Samples {
    fn start() -> (Instant, (u64,u64)) { let counts = counter::read(); (Instant::now(), counts) }
    fn end(&mut self, start: (Instant, (u64,u64))) {
        let ns = start.0.elapsed().as_nanos() as u64;
        let counts = counter::read();
        self.calls += counts.0 - start.1.0;
        self.bytes += counts.1 - start.1.1;
        self.ns.push(ns);
    }
}

fn check_get(r: Response) {
    assert_eq!(r.error_status, ErrorStatus::NoError);
    assert_eq!(r.error_index, 0);
    assert_eq!(r.varbinds.len(), 1);
    assert_eq!(r.varbinds[0].oid.arcs(), fixture::UPTIME);
    assert_eq!(r.varbinds[0].value, SnmpValue::TimeTicks(42));
}

async fn network(panel: &str, n: usize, measurements: &mut Samples) -> usize {
    let user = fixture::user("auth");
    let object = (Target::Numeric(Oid::from_arcs(fixture::UPTIME).unwrap()),
        ObjectValue::Static(SnmpValue::TimeTicks(42)));
    let engine = UsmLocalEngine { engine_id: fixture::ENGINE.to_vec(), engine_boots: 1, engine_time: 100 };
    let server = Arc::new(SnmpResponder::bind(
        ResponderConfig::in_memory("127.0.0.1", 0, vec![object]).with_v3(user.clone(), engine)
    ).await.unwrap());
    let serve = { let server = Arc::clone(&server); tokio::spawn(async move { server.serve_forever().await.unwrap() }) };
    let port = server.local_addr().port();
    let ku = UsmKeyCache::new();
    let engine_cache = Arc::new(EngineCache::new());
    let config = || V3Config::new("127.0.0.1", user.clone()).with_port(port)
        .with_timeout(Duration::from_secs(2)).with_retries(0).with_key_cache(ku.clone())
        .with_engine_cache(Arc::clone(&engine_cache));
    let first = Manager::connect_v3(config()).await.unwrap();
    let target = ["1.3.6.1.2.1.1.3.0"];
    check_get(first.get(target).await.unwrap());
    assert_eq!(ku.len(),1);
    let mut replies = 2;
    for _ in 0..n {
        match panel {
            "connect-cold" | "connect-hit" => {
                if panel == "connect-cold" { engine_cache.clear(); }
                let cfg = config();
                let t = Samples::start();
                let mgr = Manager::connect_v3(cfg).await.unwrap();
                measurements.end(t);
                check_get(mgr.get(target).await.unwrap());
                mgr.close().await;
                replies += if panel == "connect-cold" { 2 } else { 1 };
            }
            "rediscover" => {
                let t = Samples::start();
                first.rediscover_engine().await.unwrap();
                measurements.end(t);
                check_get(first.get(target).await.unwrap());
                replies += 2;
            }
            "request-get" => {
                let t = Samples::start();
                let r = first.get(target).await.unwrap();
                measurements.end(t);
                check_get(r);
                replies += 1;
            }
            _ => unreachable!()
        }
        let cached = engine_cache.get("127.0.0.1", port).unwrap();
        assert_eq!(cached.engine_id, fixture::ENGINE);
        assert_eq!(cached.engine_boots, 1);
    }
    first.close().await;
    server.close();
    assert_eq!(serve.await.unwrap(), replies, "unexpected successful UDP reply count");
    assert_eq!(server.panic_count(),0);
    replies
}

fn isolated(panel: &str, mode: &str, count: usize, n: usize, measurements: &mut Samples) {
    let user = fixture::user(mode);
    let cache = UsmKeyCache::new();
    let model = fixture::manager(user.clone(), cache.clone());
    let pdu = fixture::request(count);
    let good = model.wrap_pdu(&pdu).unwrap();
    fixture::check(model.unwrap_message(&good), &pdu);
    if mode == "auth" { assert_eq!(cache.len(),1); }
    for _ in 0..n {
        match panel {
            "wrap" => {
                let t = Samples::start();
                let wire = model.wrap_pdu(black_box(&pdu)).unwrap();
                measurements.end(t);
                fixture::check(model.unwrap_message(&wire), &pdu);
            }
            "unwrap" => {
                let t = Samples::start();
                let actual = model.unwrap_message(black_box(&good));
                measurements.end(t);
                fixture::check(actual, &pdu);
            }
            "ku-hit" | "ku-miss" => {
                let shared = if panel == "ku-hit" { cache.clone() } else { UsmKeyCache::new() };
                assert_eq!(shared.len(), usize::from(panel == "ku-hit"));
                // A newly constructed session has no active/localized key. Setup is not timed.
                let session = fixture::manager(user.clone(), shared.clone());
                let t = Samples::start();
                let wire = session.wrap_pdu(black_box(&pdu)).unwrap();
                measurements.end(t);
                assert_eq!(shared.len(),1);
                fixture::check(model.unwrap_message(&wire), &pdu);
            }
            _ => unreachable!()
        }
    }
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(args.len(),4);
    let panel = &args[0];
    let mode = &args[1];
    let count = args[2].parse::<usize>().unwrap();
    let n = args[3].parse::<usize>().unwrap();
    assert!(n > 0);
    counter::calibrate();
    let mut m = Samples { ns: Vec::with_capacity(n), calls: 0, bytes: 0 };
    let replies = if matches!(panel.as_str(), "connect-cold" | "connect-hit" | "rediscover" | "request-get") {
        assert_eq!(mode,"auth");
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(network(panel,n,&mut m))
    } else {
        isolated(panel,mode,count,n,&mut m);
        0
    };
    assert_eq!(m.ns.len(),n);
    let sum: u64 = m.ns.iter().sum();
    m.ns.sort_unstable();
    let pct = |p: usize| m.ns[(n*p).div_ceil(100)-1];
    let x = serde_json::json!({"panel":panel,"mode":mode,"varbinds":count,"validated":n,"expected_replies":replies,
        "counting":counter::ENABLED,"allocated_calls":m.calls,"requested_bytes":m.bytes,"ns_sum":sum,
        "p50_ns":pct(50),"p95_ns":pct(95),"p99_ns":(n>=1000).then(||pct(99)),
        "validation_failures":0,"transport_drop_counter":null});
    println!("{x}");
}
