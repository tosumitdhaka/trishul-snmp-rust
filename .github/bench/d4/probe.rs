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

fn response_with_payload(count: usize, size: usize) -> trishul_snmp::codec::pdu::Pdu {
    use trishul_snmp::{codec::pdu::Pdu, VarBind};
    let oid = Oid::from_arcs(fixture::UPTIME).unwrap();
    Pdu::response(7, 0, 0, (0..count).map(|_| VarBind::new(oid.clone(), SnmpValue::OctetString(vec![0x5a; size]))).collect())
}

fn isolated(panel: &str, mode: &str, count: usize, n: usize, m: &mut Samples) {
    let model = fixture::manager(fixture::user(mode), UsmKeyCache::new());
    let pdu = match panel {
        "wrap" => fixture::request(count),
        "wrap-large" => response_with_payload(count, if count == 1 {4096} else {256}),
        _ => unreachable!(),
    };
    for _ in 0..512 {
        let wire = model.wrap_pdu(&pdu).unwrap();
        fixture::check(model.unwrap_message(&wire), &pdu);
    }
    for _ in 0..n {
        let t = Samples::start();
        let wire = model.wrap_pdu(black_box(&pdu)).unwrap();
        m.end(t);
        fixture::check(model.unwrap_message(&wire), &pdu);
    }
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
    let mut m = Samples { wall_ns: None, ns: Vec::with_capacity(n), calls: 0, bytes: 0 };
    let replies = if panel.starts_with("fleet-") {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(fleet(panel,mode,count,n,&mut m))
    } else if matches!(panel.as_str(), "connect-cold" | "connect-hit" | "rediscover" | "request-get") {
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
    let x = serde_json::json!({"panel":panel,"mode":mode,"varbinds":if panel.starts_with("fleet-"){1}else{count},"width":count,"in_flight":if panel.starts_with("fleet-"){count}else{1},"validated":n,"expected_replies":replies,
        "counting":counter::ENABLED,"allocated_calls":m.calls,"requested_bytes":m.bytes,"ns_sum":sum,
        "wall_ns":m.wall_ns,"p50_ns":pct(50),"p95_ns":pct(95),"p99_ns":(n>=1000).then(||pct(99)),
        "validation_failures":0,"shared_channel_drops":if panel.starts_with("fleet-"){Some(0u64)}else{None},"kernel_drop_counter":null});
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
    use trishul_snmp::codec::pdu::{Pdu, PduKind};
    use trishul_snmp::codec::v3::{locate_auth_params,decode_scoped_pdu,decode_v3_message};
    use trishul_snmp::security::usm::UsmModel;
    let stdout=std::io::stdout(); let mut out=stdout.lock();
    for mode in ["none","auth","aes","des3"] {
        for proxy in [false,true] {
            let mut model=UsmModel::new(fixture::user(mode),b"context".to_vec(),
                Some(UsmLocalEngine {engine_id:b"local-trap".to_vec(),engine_boots:1,engine_time:40}),
                Arc::new(FixedClock),Arc::new(TestRng(std::sync::atomic::AtomicU8::new(19))));
            if proxy {model=model.with_context_engine_id(b"proxy-engine".to_vec());}
            model.adopt_engine_state(fixture::ENGINE.to_vec(),2,75);
            let mut emit = |pdu:Pdu| {
                let wire=model.wrap_pdu(&pdu).unwrap();
                let envelope=decode_v3_message(&wire).unwrap();
                let auth_pos=locate_auth_params(&wire).unwrap();
                assert_eq!(envelope.auth_params_offset,auth_pos);
                if mode=="none" || mode=="auth" {
                    let (engine,ctx,actual)=decode_scoped_pdu(&envelope.msg_data_bytes).unwrap();
                    let want_engine:&[u8]=if proxy {b"proxy-engine"} else if pdu.kind()==PduKind::SnmpV2Trap {b"local-trap"} else {fixture::ENGINE};
                    assert_eq!(engine.as_slice(),want_engine);
                    assert_eq!(ctx.as_slice(),b"context");
                    assert_eq!(actual,pdu);
                }
                out.write_all(&(wire.len() as u32).to_be_bytes()).unwrap();
                out.write_all(&(auth_pos as u32).to_be_bytes()).unwrap();
                out.write_all(&wire).unwrap();
            };
            for pdu in [fixture::request(1),fixture::request(16),response_with_payload(1,4096),
                Pdu::from_kind(PduKind::Report,8,0,0,vec![]).unwrap(),
                Pdu::from_kind(PduKind::SnmpV2Trap,9,0,0,vec![]).unwrap(),
                Pdu::from_kind(PduKind::InformRequest,10,0,0,vec![]).unwrap()] {
                emit(pdu);
            }
            if !proxy && (mode=="auth" || mode=="none") {
                for size in 0..=320 {emit(response_with_payload(1,size));}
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
