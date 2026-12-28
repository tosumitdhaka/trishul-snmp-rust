use std::{hint::black_box,hash::{Hash,Hasher,DefaultHasher},time::{Duration,Instant},sync::{Arc,atomic::{AtomicU64,Ordering::Relaxed}}};
use serde_json::json;
use trishul_snmp::{Oid,SnmpValue,Manager,V2cConfig,WalkOptions,Target};
use trishul_snmp::types::varbind::VarBind;
use trishul_snmp::codec::message::{SnmpMessage,SnmpVersion,encode_message,decode_message};
use trishul_snmp::codec::pdu::{Pdu,StandardPduKind};
use trishul_snmp::responder::{ObjectInput,ObjectValue,SnmpResponder,ResponderConfig};
fn rss(key:&str)->u64{std::fs::read_to_string("/proc/self/status").unwrap().lines().find_map(|line| line.strip_prefix(key)).unwrap().split_whitespace().next().unwrap().parse().unwrap()}
fn weights(c:&str)->Vec<usize>{
 let w:&[(usize,usize)]=match c{
  "mix"=>&[(2,5),(9,235),(12,200),(13,250),(14,250),(32,50),(128,10)],
  "apc_lengths"=>&[(13,4),(14,61),(16,9),(18,48)],
  "short"=>&[(9,1)],"heavy"=>&[(13,1),(14,1)], _=>return vec![c.parse().unwrap()]};
 let mut out=vec![];for &(n,k) in w{out.extend(std::iter::repeat_n(n,k));}
 // Deterministic interleaving without an additional RNG dependency.
 let mut s=42_u64;for k in (1..out.len()).rev(){s=s.wrapping_mul(6364136223846793005).wrapping_add(1);out.swap(k,(s as usize)%(k+1));}out
}
fn key(n:usize,i:usize)->Vec<u32>{
 let mut v=vec![1,3];let pre=[6,1,4,1,424242];while v.len()<n{let k=v.len();v.push(if k<9{pre.get(k-2).copied().unwrap_or(7)}else{(k as u32*131+(i%941)as u32)%8642+1});}
 if n>6 {v[n-1]=1+(i%16001)as u32;} v
}
struct Input{a:Vec<u32>,o:Oid,t:String,b:Vec<u8>}
fn make(n:usize,i:usize)->Input{
 let a=key(n,i);let o=Oid::from_arcs(&a).unwrap();let t=o.to_string();assert_eq!(Oid::parse(&t).unwrap(),o);
 let m=SnmpMessage{version:SnmpVersion::V2c,community:b"public".to_vec(),pdu:Pdu::standard(StandardPduKind::GetRequest,42,vec![VarBind::new(o.clone(),SnmpValue::Null)])};
 let b=encode_message(&m).unwrap();
 assert_eq!(encode_message(&decode_message(&b).unwrap()).unwrap(),b);
 Input{a,o,t,b}
}
fn batch(name:&str,cohort:&str,n:usize,mut f:impl FnMut(usize)) {
 let times=if COUNT{1}else{7};let hot=n.min(500);for i in 0..hot{f(i);}
 if COUNT{let v=counter::measure(||{for i in 0..n{f(i);}});println!("{}",json!({"kind":"alloc","op":name,"cohort":cohort,"n":n,"alloc_calls":v[0],"alloc_bytes":v[1],"realloc_calls":v[2],"realloc_bytes":v[3]}));}
 else {let mut samples=Vec::with_capacity(times);for _ in 0..times{let start=Instant::now();for i in 0..n{f(i);}samples.push(start.elapsed().as_nanos() as u64);}println!("{}",json!({"kind":"time","op":name,"cohort":cohort,"n":n,"batch_ns":samples}));}
}
fn micro(){
 if COUNT{counter::calibrate();}
 for c in ["2","9","12","13","14","32","128","mix","apc_lengths"]{
 let w=weights(c);let v:Vec<_>=w.iter().enumerate().map(|(i,&n)|make(n,i)).collect();let len=v.len();let mut h=DefaultHasher::new();for k in &v{k.b.hash(&mut h);}
 println!("{}",json!({"kind":"fixture","cohort":c,"items":len,"wire_digest":h.finish().to_string()}));
 let n=if c=="mix"{10_000}else if c=="apc_lengths"{12_200}else{10_000};
 batch("from_arcs",c,n,|i|{drop(black_box(Oid::from_arcs(black_box(&v[i%len].a)).unwrap()));});
 batch("parse",c,n,|i|{drop(black_box(Oid::parse(black_box(&v[i%len].t)).unwrap()));});
 batch("clone",c,n,|i|{drop(black_box(black_box(&v[i%len].o).clone()));});
 batch("hash",c,n,|i|{let mut h=DefaultHasher::new();black_box(&v[i%len].o).hash(&mut h);black_box(h.finish());});
 batch("decode_v2c",c,n,|i|{drop(black_box(decode_message(black_box(&v[i%len].b)).unwrap()));});
 }
 let (b,path)=fixture::build_synthetic_5k_bundle();for case in fixture::lookup_cases(){fixture::assert_case(&b,&case);batch("mib_5k",&case.name,1500,|_|{drop(black_box(b.lookup(black_box(&case.oid))));});}std::fs::remove_file(path).unwrap();
}
fn dense(c:&str){
 let w=weights(c);let a:Vec<_>=w.iter().enumerate().map(|(i,&n)|key(n,i)).collect();
 let pre=rss("VmRSS:");let mut v=Vec::with_capacity(250000);for i in 0..250000{v.push(VarBind::new(Oid::from_arcs(&a[i%a.len()]).unwrap(),SnmpValue::Integer(i as i32)));}
 let checksum:u64=v.iter().enumerate().map(|(i,x)|{assert_eq!(x.value,SnmpValue::Integer(i as i32));x.oid.arcs().iter().map(|&n|n as u64).sum::<u64>()}).sum();black_box(&v);
 let post=rss("VmRSS:");let peak=rss("VmHWM:");println!("{}",json!({"kind":"dense","cohort":c,"rows":v.len(),"checksum":checksum,"vec_capacity_bytes":v.capacity()*size_of::<VarBind>(),"before_rss_kib":pre,"retained_rss_kib":post,"peak_rss_kib":peak}));
}
fn rows(c:&str)->(Vec<ObjectInput>,Vec<(Oid,SnmpValue)>){
 let mut data=Vec::new();let mut expected=Vec::new();for i in 1..=200u32{let mut a=vec![1,3,6,1,4,1,99999,1,1];a.push(i);if c=="heavy"{a.extend_from_slice(&[3,6,1]);if i%2==0{a.push(7);}}let o=Oid::from_arcs(&a).unwrap();
 let value=match i%5{1=>SnmpValue::OctetString(format!("iface-{i}").into_bytes()),2=>SnmpValue::Integer(i as i32),3=>SnmpValue::Counter32(1000+i),4=>SnmpValue::Gauge32(500+i),_=>SnmpValue::TimeTicks(i*100)};data.push((Target::Numeric(o.clone()),ObjectValue::Static(value.clone())));expected.push((o,value));}
 data.push((Target::Numeric(Oid::parse("1.3.6.1.4.1.99999.2.1.1").unwrap()),ObjectValue::Static(SnmpValue::Integer(999))));(data,expected)
}
async fn call(m:&Manager,bulk:bool,ex:&[(Oid,SnmpValue)])->u64{
 let opt=WalkOptions::default().with_bulk(bulk).with_max_repetitions(25);let now=Instant::now();let items=if bulk{m.bulkwalk("1.3.6.1.4.1.99999.1.1",opt).await}else{m.walk("1.3.6.1.4.1.99999.1.1",opt).await}.unwrap();let dt=now.elapsed().as_nanos() as u64;
 assert_eq!(items.len(),ex.len());for (v,(o,k)) in items.iter().zip(ex){assert_eq!(&v.oid,o);assert_eq!(&v.value,k);}black_box(&items);dt
}
async fn session(port:u16)->Manager{Manager::connect_v2c(V2cConfig::new("127.0.0.1","public").with_port(port).with_retries(0).with_timeout(Duration::from_secs(2))).await.unwrap()}
async fn walk(c:&str){
 let (input,ex)=rows(c);let responder=Arc::new(SnmpResponder::bind(ResponderConfig::in_memory("127.0.0.1",0,input)).await.unwrap());let dest=responder.local_addr();assert!(dest.ip().is_loopback());let r=responder.clone();let server=tokio::spawn(async move{let _=r.serve_forever().await;});
 let direct=session(dest.port()).await;
 for bulk in [false,true]{
 // One serial request/response outstanding in this untimed loopback-only proxy.
 let sock=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();let port=sock.local_addr().unwrap().port();let upstream=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();upstream.connect(dest).await.unwrap();
 let req=Arc::new(AtomicU64::new(0));let rsp=Arc::new(AtomicU64::new(0));let (rq,rp)=(req.clone(),rsp.clone());
 let relay=tokio::spawn(async move{let mut buf=vec![0u8;65535];loop{let(n,peer)=sock.recv_from(&mut buf).await.unwrap();assert!(peer.ip().is_loopback());rq.fetch_add(1,Relaxed);upstream.send(&buf[..n]).await.unwrap();let n=upstream.recv(&mut buf).await.unwrap();rp.fetch_add(1,Relaxed);sock.send_to(&buf[..n],peer).await.unwrap();}});
 let counted=session(port).await;call(&counted,bulk,&ex).await;drop(counted);relay.abort();let _=relay.await;let rq=req.load(Relaxed);let rp=rsp.load(Relaxed);assert!(rq>0);assert_eq!(rq,rp);
 for _ in 0..5{call(&direct,bulk,&ex).await;}let mut samples=Vec::new();for _ in 0..32{samples.push(call(&direct,bulk,&ex).await);}
 println!("{}",json!({"kind":"walk","op":if bulk{"bulkwalk"}else{"walk"},"cohort":c,"n":32,"rows":200,"requests_preflight":rq,"responses_preflight":rp,"whole_walk_ns":samples,"peak_rss_kib":rss("VmHWM:")}));
 }responder.close();server.abort();let _=server.await;
}
// Behavioral treatment sentinel, checked before any timing. Compare addresses
// while the Oid remains borrowed/pinned by the stack binding; no raw read.
fn identity() {
 if COUNT { counter::calibrate(); }
 for n in [12,13,14,32] {
  let arcs=key(n,0);
  let o=Oid::from_arcs(&arcs).unwrap();
  assert_eq!(o.arcs().len(),n);
  let lo=std::ptr::from_ref(&o).addr();
  let p=o.arcs().as_ptr().addr();
  let inline=p>=lo && p.checked_add(n*size_of::<u32>()).unwrap()<=lo+size_of::<Oid>();
  let clone_counts=if COUNT {
   Some(counter::measure(|| {drop(black_box(black_box(&o).clone()));}))
  } else {None};
  println!("{}",json!({"arcs":n,"inline":inline,"clone_counts":clone_counts,"oid_bytes":size_of::<Oid>(),"varbind_bytes":size_of::<VarBind>()}));
 }
}
fn main(){
 let args:Vec<_>=std::env::args().collect();match args[1].as_str(){
 "sizes"=>println!("{}",json!({"kind":"sizes","oid":[size_of::<Oid>(),align_of::<Oid>()],"value":[size_of::<SnmpValue>(),align_of::<SnmpValue>()],"varbind":[size_of::<VarBind>(),align_of::<VarBind>()]})),
 "identity"=>identity(),"micro"=>micro(),"dense"=>dense(&args[2]),"walk"=>tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(walk(&args[2])),_=>panic!("probe mode")}
}
