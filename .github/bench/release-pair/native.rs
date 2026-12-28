use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::{JoinHandle, JoinSet};
use trishul_snmp::{Error, ErrorStatus, Manager, MibBundle, Oid, SnmpValue, Target, V2cConfig};
use trishul_snmp::error::TranslationError;
use trishul_snmp::responder::{ObjectValue, ResponderConfig, SnmpResponder};
use trishul_snmp::transport::shared::SharedUdpTransport;
#[allow(dead_code)]
mod mib_fixture { include!(concat!(env!("RB_KIT_ABS"), "/mib_fixture.rs")); }

struct Stats { wall_ns: u64, lats: Vec<u64>, counts: Option<[u64;4]>, drops: Option<u64> }
fn pct(xs: &[u64], p: usize) -> Option<u64> {
    if xs.is_empty(){ None } else { Some(xs[(p * xs.len()).div_ceil(100) - 1]) }
}
fn now_ns(t: Instant) -> u64 { u64::try_from(t.elapsed().as_nanos()).expect("elapsed ns") }
fn run_mib_case(bundle:&MibBundle, case:&mib_fixture::LookupCase, miss_msg:&str) -> u64 {
    let start = if COUNTING { None } else { Some(Instant::now()) };
    let actual = bundle.lookup(black_box(&case.oid));
    let ns = start.map_or(0,now_ns);
    match (&case.suffix,actual) {
       (Some(suffix), Ok(m)) => {
            assert_eq!(m.oid,case.oid);
            assert_eq!(m.module,"BENCH-MIB"); assert_eq!(m.symbol,"benchObj2449");
            assert_eq!(m.matched_oid.arcs(), &[1,3,6,1,4,1,99999,25,50]);
            assert_eq!(m.suffix.as_slice(),suffix.as_slice()); black_box(m);
       },
       (None,Err(Error::Translation(TranslationError::UnknownOid(s))))=>{ assert_eq!(s.as_str(), miss_msg); black_box(s); },
       _=> panic!("unexpected lookup result")
    }; ns
}
fn mib(panel:&str,n:usize)->Stats {
    let (bundle,path)=mib_fixture::build_synthetic_5k_bundle();
    let nm=match panel { "mib-exact"=>"lookup_exact_5k", "mib-prefix"=>"lookup_prefix_5k_128_arcs", "mib-miss"=>"lookup_miss_5k_128_arcs", _=>panic!("unknown MIB panel") };
    let case=mib_fixture::lookup_cases().into_iter().find(|c| c.name==nm).unwrap();
    let miss_msg=format!("Unknown numeric OID: {}",case.oid.display());
    for _ in 0..256 { black_box(run_mib_case(&bundle,&case,&miss_msg)); }
    let mut lats=Vec::with_capacity(if COUNTING {0} else {n});
    rb_count::begin(); let wall=Instant::now();
    for _ in 0..n { let ns=run_mib_case(&bundle,&case,&miss_msg); if !COUNTING {lats.push(ns);} }
    let wall_ns=now_ns(wall); let counts=rb_count::end();
    std::fs::remove_file(path).unwrap();
    Stats{wall_ns,lats,counts,drops:None}
}
struct Endpoint { mgr:Arc<Manager>, name:Arc<str>, oid:Oid, expected:SnmpValue }
struct Fleet {
    shared:Arc<SharedUdpTransport>, targets:Vec<Endpoint>, servers:Vec<Arc<SnmpResponder>>, tasks:Vec<JoinHandle<()>>
}
impl Fleet {
 async fn open(panel:&str)->(Self,usize) {
    let (peers,sessions,c) = match panel { "fleet-one"=>(1,1,1),"fleet-same"=>(1,4,32),"fleet-distinct"=>(16,1,32), _=>panic!("unknown fleet panel") };
    let shared=SharedUdpTransport::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap()).await.unwrap();
    let mut this=Self{shared,targets:vec![],servers:vec![],tasks:vec![]};
    for i in 0..peers {
        let mut objects=Vec::with_capacity(sessions);
        let mut names=Vec::with_capacity(sessions);
        for j in 0..sessions {
            let ix=i*sessions+j;
            let name:Arc<str>=format!("1.3.6.1.4.1.99999.1.{}.0",ix+1).into();
            let oid=Oid::parse(&name).unwrap();
            let expected=if panel=="fleet-one" { SnmpValue::TimeTicks(100) } else {
                SnmpValue::OctetString((0..1200usize).map(|k| ((k+ix*19)%251) as u8).collect())
            };
            objects.push((Target::Numeric(oid.clone()),ObjectValue::Static(expected.clone())));
            names.push((name,oid,expected));
        }
        let resp=Arc::new(SnmpResponder::bind(ResponderConfig::in_memory("127.0.0.1",0,objects)).await.unwrap());
        let peer=resp.local_addr(); assert!(peer.ip().is_loopback());
        let clone=resp.clone();
        this.tasks.push(tokio::spawn(async move { let _=clone.serve_forever().await; }));
        this.servers.push(resp);
        for (name,oid,expected) in names {
            let mgr=Manager::connect_v2c_shared(V2cConfig::new("127.0.0.1","public").with_port(peer.port()).with_timeout(Duration::from_secs(2)).with_retries(0),&this.shared).await.unwrap();
            this.targets.push(Endpoint{mgr:Arc::new(mgr),name,oid,expected});
        }
    }
    assert_eq!(this.targets.len(),peers*sessions);
    assert_eq!(this.shared.active_target_count(),this.targets.len());
    (this,c)
 }
 async fn batch(&self,c:usize,base:usize,lats:&mut Vec<u64>,capture:bool) {
    assert!((1..=32).contains(&c)); let mut set=JoinSet::new();
    for k in 0..c {
        let ix=(base+k)%self.targets.len();
        let target=&self.targets[ix];
        let m=target.mgr.clone(); let name=target.name.clone();
        set.spawn(async move {
            let t=if !COUNTING && capture {Some(Instant::now())} else {None};
            let v=m.get([name.as_ref()]).await.expect("known synthetic GET");
            (k,ix,v,t.map_or(0,now_ns))
        });
    }
    let mut mask=0u64;
    while let Some(x)=set.join_next().await{
        let (k,ix,v,ns)=x.unwrap(); let bit=1u64<<k; assert_eq!(mask&bit,0); mask|=bit;
        let e=&self.targets[ix];
        assert_eq!(v.error_status,ErrorStatus::NoError); assert_eq!(v.error_index,0);
        assert_eq!(v.varbinds.len(),1); assert_eq!(v.varbinds[0].oid,e.oid); assert_eq!(v.varbinds[0].value,e.expected);
        if !COUNTING && capture { lats.push(ns); }
        black_box(v);
    }
    assert_eq!(mask,(1u64<<c)-1);
 }
 async fn close(self){
    for x in &self.targets { x.mgr.close().await; }
    assert_eq!(self.shared.active_target_count(),0); self.shared.close().await;
    for s in self.servers{s.close();}
    for t in self.tasks{t.abort();let _=t.await;}
 }
}
async fn fleet(panel:&str,n:usize)->Stats {
    let (f,c)=Fleet::open(panel).await; let mut lats=Vec::with_capacity(if COUNTING {0} else {n});
    for i in 0..16 {f.batch(c,i*c,&mut lats,false).await;}
    assert_eq!(f.shared.dropped_datagrams(),0);
    rb_count::begin(); let wall=Instant::now();
    for off in (0..n).step_by(c){ f.batch(c.min(n-off),off,&mut lats,true).await; }
    let wall_ns=now_ns(wall); let counts=rb_count::end(); let drops=f.shared.dropped_datagrams(); assert_eq!(drops,0);
    f.close().await; Stats{wall_ns,lats,counts,drops:Some(drops)}
}
fn main(){
    assert_eq!(trishul_snmp::VERSION,env!("RB_VERSION")); let args=std::env::args().collect::<Vec<_>>();
    if args.len()==2 && args[1]=="--fixture-digest" {
        let (_bundle,path)=mib_fixture::build_synthetic_5k_bundle();
        let result=std::process::Command::new("sha256sum").arg(&path).output().expect("sha256sum");
        assert!(result.status.success()); let result=std::str::from_utf8(&result.stdout).unwrap();
        println!("{}",result.split_whitespace().next().unwrap());
        std::fs::remove_file(path).unwrap();return
    }
    if args.len()==2 && args[1]=="--identity" {
        println!("{}",serde_json::json!({"version":trishul_snmp::VERSION,"counting":COUNTING,"source":env!("RB_COMPILED_SHA")}));
        return
    }
    assert_eq!(args.len(),3); let panel=&args[1]; let n:usize=args[2].parse().unwrap(); assert!(n>0);
    rb_count::calibrate();
    let mut s=if panel.starts_with("mib-"){mib(panel,n)}else{tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(fleet(panel,n))};
    assert_eq!(s.lats.len(),if COUNTING{0}else{n}); s.lats.sort_unstable();
    println!("{}",serde_json::json!({"version":trishul_snmp::VERSION,"source":env!("RB_COMPILED_SHA"),"panel":panel,"counting":COUNTING,"validated":n,"wall_ns":s.wall_ns,
       "p50_ns":pct(&s.lats,50),"p95_ns":pct(&s.lats,95),"p99_ns":pct(&s.lats,99),
       "allocations":s.counts.map(|x|x[0]),"requested_bytes":s.counts.map(|x|x[1]),"reallocs":s.counts.map(|x|x[2]),"reallocated_bytes":s.counts.map(|x|x[3]),"errors":0,"shared_drops":s.drops}));
}
