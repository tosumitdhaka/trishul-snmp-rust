// Linux benchmark-support executable, installed only into an isolated evidence checkout.
// counter.rs is plain for timing, or a calibrated Rust System allocator wrapper for counting.
#[path = "d0/counter.rs"] mod counter;
#[path = "../benches/support/usm_fixture.rs"]
mod fixture;

use std::hint::black_box;
use std::sync::Arc;
use trishul_snmp::{AuthKey,AuthProtocol,PrivKey,PrivProtocol,UsmUser};
use std::time::{Duration, Instant};
use trishul_snmp::responder::ObjectValue;
use trishul_snmp::{EngineCache, ErrorStatus, Manager, Oid, ResponderConfig, Response, SnmpResponder, SnmpValue, Target, UsmKeyCache, UsmLocalEngine, V3Config};


// Only fixed, public, synthetic fixture inputs. No packet or key is logged.
fn profile(s:&str)->UsmUser {
    if s=="aes-same" {
        UsmUser::auth_priv("bench",AuthProtocol::Sha256,AuthKey::passphrase(b"fixture-auth-0001"),
            PrivProtocol::Aes128,PrivKey::passphrase(b"fixture-auth-0001")).unwrap()
    } else { fixture::user(s) }
}
fn entry_count(s:&str)->usize {match s {"none"=>0,"aes"=>2,"auth"|"aes-same"=>1,_=>panic!("mode")}}
struct Samples { ns:Vec<u64>,calls:u64,bytes:u64,ops:u64,kind:String }
impl Samples {
    fn new(n:usize,kind:&str)->Self { Self{ns:Vec::with_capacity(if kind=="time"{n}else{0}),calls:0,bytes:0,ops:0,kind:kind.into()} }
    #[inline]
    fn start(&self)->(Option<Instant>,(u64,u64)) {
        (if self.kind=="time"{Some(Instant::now())}else{None},
         if self.kind=="alloc"{counter::read()}else{(0,0)})
    }
    fn end(&mut self,s:(Option<Instant>,(u64,u64))) {
        if let Some(t)=s.0 {self.ns.push(t.elapsed().as_nanos() as u64);}
        if self.kind=="alloc"{let v=counter::read();self.calls+=v.0-s.1.0;self.bytes+=v.1-s.1.1;}
        self.ops+=1;
    }
}
fn check_get(r: Response) {
    assert_eq!(r.error_status, ErrorStatus::NoError);
    assert_eq!(r.error_index, 0);
    assert_eq!(r.varbinds.len(), 1);
    assert_eq!(r.varbinds[0].oid.arcs(), fixture::UPTIME);
    assert_eq!(r.varbinds[0].value, SnmpValue::TimeTicks(42));
}

async fn network(panel: &str, mode:&str, n: usize, measurements: &mut Samples) -> usize {
    let user = profile(mode);
    let expected_entries=entry_count(mode);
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
    assert_eq!(ku.len(),expected_entries);
    let mut replies = 2;
    for _ in 0..n {
        match panel {
            "new-both" | "new-engine" | "new-ku" | "new-empty" => {
                // Pinned synthetic user for every operation. Prime/clear cache state explicitly.
                let has_engine = panel=="new-both" || panel=="new-engine";
                let has_ku = panel=="new-both" || panel=="new-ku";
                if !has_engine {engine_cache.clear();}
                if !has_ku {ku.clear();}
                assert_eq!(engine_cache.len(),usize::from(has_engine));
                assert_eq!(ku.len(),if has_ku {expected_entries} else {0});
                let cfg=config();
                let start=measurements.start();
                let mgr=Manager::connect_v3(cfg).await.unwrap();
                let response=mgr.get(target).await.unwrap();
                measurements.end(start);
                check_get(response); assert_eq!(ku.len(),expected_entries);
                mgr.close().await;
                replies += if has_engine {1} else {2};
            }
            "connect-cold" | "connect-hit" => {
                if panel == "connect-cold" { engine_cache.clear(); }
                let cfg = config();
                let t = measurements.start();
                let mgr = Manager::connect_v3(cfg).await.unwrap();
                measurements.end(t);
                check_get(mgr.get(target).await.unwrap());
                mgr.close().await;
                replies += if panel == "connect-cold" { 2 } else { 1 };
            }
            "rediscover" => {
                let t = measurements.start();
                first.rediscover_engine().await.unwrap();
                measurements.end(t);
                check_get(first.get(target).await.unwrap());
                replies += 2;
            }
            "request-get" => {
                let t = measurements.start();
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
    let user = profile(mode);
    let cache = UsmKeyCache::new();
    let model = fixture::manager(user.clone(), cache.clone());
    if panel == "wrap-long" {model.adopt_engine_state(vec![0x83;96],1,100);}
    let pdu = fixture::request(count);
    let good = model.wrap_pdu(&pdu).unwrap();
    fixture::check(model.unwrap_message(&good), &pdu);
    let entries=entry_count(mode);
    assert_eq!(cache.len(),entries);
    for _ in 0..n {
        match panel {
            "wrap" | "wrap-long" => {
                let t = measurements.start();
                let wire = model.wrap_pdu(black_box(&pdu)).unwrap();
                measurements.end(t);
                fixture::check(model.unwrap_message(&wire), &pdu);
            }
            "adopt" => {
                let id=fixture::ENGINE.to_vec(); let t=measurements.start(); model.adopt_engine_state(id,1,100); measurements.end(t);
                assert_eq!(model.peer_engine_id(),fixture::ENGINE);
            }
            "unwrap" => {
                let t = measurements.start();
                let actual = model.unwrap_message(black_box(&good));
                measurements.end(t);
                fixture::check(actual, &pdu);
            }
            "ku-hit" | "ku-miss" => {
                let shared = if panel == "ku-hit" { cache.clone() } else { UsmKeyCache::new() };
                assert_eq!(shared.len(), if panel == "ku-hit" {entries} else {0});
                // A newly constructed session has no active/localized key. Setup is not timed.
                let session = fixture::manager(user.clone(), shared.clone());
                let t = measurements.start();
                let wire = session.wrap_pdu(black_box(&pdu)).unwrap();
                measurements.end(t);
                assert_eq!(shared.len(),entries);
                fixture::check(model.unwrap_message(&wire), &pdu);
            }
            _ => unreachable!()
        }
    }
}


fn main(){
 let a:Vec<_>=std::env::args().skip(1).collect();
 if a.as_slice()==["wire"]{wire_oracle();return}
 assert_eq!(a.len(),6);
 let panel=&a[0];let mode=&a[1];let width=a[2].parse().unwrap();let count:usize=a[3].parse().unwrap();let warm:usize=a[4].parse().unwrap();let kind=&a[5];
 assert!(count>0 && ["time","rss","alloc"].contains(&kind.as_str()));
 assert_eq!(kind=="alloc",counter::ENABLED);counter::calibrate();
 let rt=if panel.starts_with("new-"){Some(tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap())}else{None};
 let run=|n:usize,m:&mut Samples|->usize {if let Some(rt)=&rt {assert_eq!(width,1);rt.block_on(network(panel,mode,n,m))}else{isolated(panel,mode,width,n,m);0}};
 let mut w=Samples::new(0,"rss"); let _warm_replies=run(warm,&mut w);assert_eq!(w.ops as usize,warm);
 let mut m=Samples::new(count,kind);let wall=Instant::now();let replies=run(count,&mut m);let wall_ns=wall.elapsed().as_nanos() as u64;
 assert_eq!(m.ops as usize,count);assert_eq!(m.ns.len(),if kind=="time"{count}else{0});
 let rate_ns:u64=m.ns.iter().sum();
 if kind=="time" {
     if let Some(path)=std::env::var_os("D3_TRACE_PATH"){use std::io::Write;let mut trace=std::io::BufWriter::new(std::fs::File::create(path).unwrap());
       for v in &m.ns {trace.write_all(&v.to_le_bytes()).unwrap();}trace.flush().unwrap();}
 }
 m.ns.sort_unstable();
 let p=|q:usize|if kind=="time"{Some(m.ns[(count*q).div_ceil(100)-1])}else{None};
 println!("{}",serde_json::json!({"panel":panel,"mode":mode,"width":width,"kind":kind,"warm":warm,"ops":count,
   "validated":m.ops,"fixture_validated":true,"checked_replies":replies,"failure_count":0,
   "calls":m.calls,"requested_bytes":m.bytes,"ns_sum":rate_ns,"wall_ns":wall_ns,"p50_ns":p(50),"p95_ns":p(95),"p99_ns":p(99)}));
}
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

