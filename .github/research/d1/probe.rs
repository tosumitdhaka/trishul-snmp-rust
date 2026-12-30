// Linux benchmark-support executable, installed only into an isolated evidence checkout.
// counter.rs is plain for timing, or a calibrated Rust System allocator wrapper for counting.
#[path = "d0/counter.rs"] mod counter;
#[path = "../benches/support/usm_fixture.rs"]
mod fixture;

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};
use trishul_snmp::responder::ObjectValue;
use trishul_snmp::{EngineCache, ErrorStatus, Manager, Oid, ResponderConfig, Response, SnmpResponder, SnmpValue, Target, UsmKeyCache, UsmLocalEngine, V3Config};

struct Samples { wall_ns: Option<u64>, ns: Vec<u64>, calls: u64, bytes: u64 }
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
    let config = || { let cfg = V3Config::new("127.0.0.1", user.clone()).with_port(port)
        .with_timeout(Duration::from_secs(2)).with_retries(0).with_key_cache(ku.clone())
        ; if panel == "connect-no-cache" { cfg } else { cfg.with_engine_cache(Arc::clone(&engine_cache)) } };
    let first = Manager::connect_v3(config()).await.unwrap();
    let target = ["1.3.6.1.2.1.1.3.0"];
    check_get(first.get(target).await.unwrap());
    assert_eq!(ku.len(),1);
    let mut replies = 2;
    let warm = if counter::ENABLED { 0 } else { 512 };
    let mut wall = Instant::now();
    for i in 0..(n+warm) {
        if i == warm {
            measurements.ns.clear();
            measurements.calls=0;
            measurements.bytes=0;
            wall=Instant::now();
        }
        match panel {
            "new-both" | "new-engine" | "new-ku" | "new-empty" => {
                // Pinned synthetic user for every operation. Prime/clear cache state explicitly.
                let has_engine = panel=="new-both" || panel=="new-engine";
                let has_ku = panel=="new-both" || panel=="new-ku";
                if !has_engine {engine_cache.clear();}
                if !has_ku {ku.clear();}
                assert_eq!(engine_cache.len(),usize::from(has_engine));
                assert_eq!(ku.len(),usize::from(has_ku));
                let cfg=config();
                let start=Samples::start();
                let mgr=Manager::connect_v3(cfg).await.unwrap();
                let response=mgr.get(target).await.unwrap();
                measurements.end(start);
                check_get(response); assert_eq!(ku.len(),1);
                mgr.close().await;
                replies += if has_engine {1} else {2};
            }
            "connect-no-cache" | "connect-cold" | "connect-hit" => {
                if panel == "connect-cold" { engine_cache.clear(); }
                let cfg = config();
                let t = Samples::start();
                let mgr = Manager::connect_v3(cfg).await.unwrap();
                measurements.end(t);
                check_get(mgr.get(target).await.unwrap());
                mgr.close().await;
                replies += if panel != "connect-hit" { 2 } else { 1 };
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
        if panel == "connect-no-cache" { assert!(engine_cache.is_empty()); continue; }
        let cached = engine_cache.get("127.0.0.1", port).unwrap();
        assert_eq!(cached.engine_id, fixture::ENGINE);
        assert_eq!(cached.engine_boots, 1);
    }
    measurements.wall_ns=Some(wall.elapsed().as_nanos() as u64);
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
    if panel == "wrap-long" {model.adopt_engine_state(vec![0x83;96],1,100);}
    let pdu = fixture::request(count);
    let good = model.wrap_pdu(&pdu).unwrap();
    fixture::check(model.unwrap_message(&good), &pdu);
    let entries = if mode == "auth" {1} else if mode == "none" {0} else {2};
    assert_eq!(cache.len(),entries);
    if panel == "wrap" && !counter::ENABLED {
        for _ in 0..2048 {
            let frame=model.wrap_pdu(black_box(&pdu)).unwrap();
            fixture::check(model.unwrap_message(&frame), &pdu);
        }
    }
    let wall=Instant::now();
    for _ in 0..n {
        match panel {
            "wrap" | "wrap-long" => {
                let t = Samples::start();
                let wire = model.wrap_pdu(black_box(&pdu)).unwrap();
                measurements.end(t);
                fixture::check(model.unwrap_message(&wire), &pdu);
            }
            "adopt" => {
                let id=fixture::ENGINE.to_vec(); let t=Samples::start(); model.adopt_engine_state(id,1,100); measurements.end(t);
                assert_eq!(model.peer_engine_id(),fixture::ENGINE);
            }
            "unwrap" => {
                let t = Samples::start();
                let actual = model.unwrap_message(black_box(&good));
                measurements.end(t);
                fixture::check(actual, &pdu);
            }
            "ku-hit" | "ku-miss" => {
                let shared = if panel == "ku-hit" { cache.clone() } else { UsmKeyCache::new() };
                assert_eq!(shared.len(), if panel == "ku-hit" {entries} else {0});
                // A newly constructed session has no active/localized key. Setup is not timed.
                let session = fixture::manager(user.clone(), shared.clone());
                let t = Samples::start();
                let wire = session.wrap_pdu(black_box(&pdu)).unwrap();
                measurements.end(t);
                assert_eq!(shared.len(),entries);
                fixture::check(model.unwrap_message(&wire), &pdu);
            }
            _ => unreachable!()
        }
    }
    measurements.wall_ns=Some(wall.elapsed().as_nanos() as u64);
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.as_slice()==["wire"] { wire_oracle(); return; }
    assert_eq!(args.len(),4);
    let panel = &args[0];
    let mode = &args[1];
    let count = args[2].parse::<usize>().unwrap();
    let n = args[3].parse::<usize>().unwrap();
    assert!(n > 0);
    counter::calibrate();
    if panel == "ku-hit" && mode == "auth" && count == 16 && n == 120000 {
        let mut warm = Samples { wall_ns: None, ns: Vec::with_capacity(2048), calls: 0, bytes: 0 };
        isolated(panel, mode, count, 2048, &mut warm);
        assert_eq!(warm.ns.len(), 2048);
    }
    let mut m = Samples { wall_ns: None, ns: Vec::with_capacity(n), calls: 0, bytes: 0 };
    let replies = if panel.starts_with("fleet-") {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(fleet(panel,mode,count,n,&mut m))
    } else if panel.starts_with("new-") || matches!(panel.as_str(), "connect-no-cache" | "connect-cold" | "connect-hit" | "rediscover" | "request-get") {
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
        "wall_ns":m.wall_ns,"p50_ns":pct(50),"p95_ns":pct(95),"p99_ns":(n>=1000).then(||pct(99)),
        "validation_failures":0,"transport_drop_counter":null});
    println!("{x}");
}

// Local-only paired measurement extensions. Not linked into the library.
fn wire_oracle() {
    struct FixedClock;
    impl trishul_snmp::time::Clock for FixedClock {
        fn monotonic(&self)->Duration { Duration::ZERO }
        fn unix(&self)->u64 { 1_700_000_000 }
    }
    struct TestRng(std::sync::atomic::AtomicU8);
    impl trishul_snmp::time::Rng for TestRng {
        fn fill_bytes(&self, buf:&mut [u8]) {
            let k=self.0.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
            for (i,b) in buf.iter_mut().enumerate(){ *b=k.wrapping_add(i as u8); }
        }
    }
    use std::io::Write;
    use trishul_snmp::security::usm::UsmModel;
    let out=std::io::stdout(); let mut out=out.lock();
    for mode in ["none","auth","aes","des3"] {
        let model=UsmModel::new(fixture::user(mode),b"context".to_vec(),
            Some(UsmLocalEngine { engine_id:b"local-trap".to_vec(), engine_boots:1,engine_time:40 }),
            Arc::new(FixedClock),Arc::new(TestRng(std::sync::atomic::AtomicU8::new(19))))
            .with_context_engine_id(b"proxy-engine".to_vec());
        for (len,boots) in [(5,2),(32,3),(33,3),(255,3),(5,4)] {
            model.adopt_engine_state(vec![0x83;len],boots,75);
            for pdu in [fixture::request(1),fixture::request(16),
                trishul_snmp::codec::pdu::Pdu::from_kind(trishul_snmp::codec::pdu::PduKind::SnmpV2Trap,9_i32,0,0,vec![]).unwrap(),
                trishul_snmp::codec::pdu::Pdu::from_kind(trishul_snmp::codec::pdu::PduKind::InformRequest,10_i32,0,0,vec![]).unwrap()] {
                let wire=model.wrap_pdu(&pdu).unwrap();
                out.write_all(&(wire.len() as u32).to_be_bytes()).unwrap(); out.write_all(&wire).unwrap();
            }
        }
    }
}

async fn fleet(panel:&str, mode:&str, width:usize, n:usize, m:&mut Samples) -> usize {
    use trishul_snmp::SharedUdpTransport;
    let num_peers=if panel=="fleet-same" {1} else {2};
    let user=fixture::user(mode);
    let shared=SharedUdpTransport::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut agents=Vec::new(); let mut services=Vec::new(); let mut sessions=Vec::new();
    let oids=["1.3.6.1.2.1.1.3.0","1.3.6.1.2.1.1.7.0"];
    for peer in 0..num_peers {
        let mut id=fixture::ENGINE.to_vec(); *id.last_mut().unwrap()+=peer as u8;
        let engine=UsmLocalEngine{ engine_id:id,engine_boots:1,engine_time:100 };
        let objects=(0..2).map(|slot| (Target::Numeric(Oid::from_arcs(&[1,3,6,1,2,1,1,if slot==0{3}else{7},0]).unwrap()),
            ObjectValue::Static(SnmpValue::TimeTicks(100+peer as u32*10+slot as u32)))).collect();
        let agent=Arc::new(SnmpResponder::bind(ResponderConfig::in_memory("127.0.0.1",0,objects)
            .with_v3(user.clone(),engine)).await.unwrap());
        let srv=Arc::clone(&agent);
        services.push(tokio::spawn(async move { srv.serve_forever().await.unwrap() }));
        agents.push(agent);
    }
    for s in 0..2 {
        let port=agents[s%num_peers].local_addr().port();
        sessions.push(Arc::new(Manager::connect_v3_shared(V3Config::new("127.0.0.1",user.clone())
            .with_port(port).with_timeout(Duration::from_secs(2)).with_retries(0),&shared).await.unwrap()));
    }
    for s in 0..2 {
        let r=sessions[s].get([oids[s]]).await.unwrap();
        assert_eq!(r.varbinds[0].value,SnmpValue::TimeTicks(100+(s%num_peers) as u32*10+s as u32));
    }
    let (calls,bytes)=counter::read();
    let wall=Instant::now();
    for start in (0..n).step_by(width) {
        let mut jobs=tokio::task::JoinSet::new();
        for i in start..(start+width).min(n) {
            let s=i%2; let mgr=Arc::clone(&sessions[s]);
            jobs.spawn(async move {
                let t=Instant::now(); let r=mgr.get([oids[s]]).await.unwrap(); let ns=t.elapsed().as_nanos() as u64;
                assert_eq!(r.error_status,ErrorStatus::NoError); assert_eq!(r.error_index,0);
                assert_eq!(r.varbinds.len(),1); assert_eq!(r.varbinds[0].oid.arcs(),&[1,3,6,1,2,1,1,if s==0{3}else{7},0]);
                assert_eq!(r.varbinds[0].value,SnmpValue::TimeTicks(100+(s%num_peers) as u32*10+s as u32));
                ns
            });
        }
        while let Some(r)=jobs.join_next().await { m.ns.push(r.unwrap()); }
    }
    m.wall_ns=Some(wall.elapsed().as_nanos() as u64);
    let after=counter::read(); m.calls=after.0-calls; m.bytes=after.1-bytes;
    assert_eq!(shared.dropped_datagrams(),0);
    for mgr in sessions { mgr.close().await; }
    assert_eq!(shared.active_target_count(),0);
    shared.close().await;
    for srv in &agents { srv.close(); assert_eq!(srv.panic_count(),0); }
    let mut replies=0; for task in services { replies+=task.await.unwrap(); }
    assert_eq!(replies,n+4); replies
}
