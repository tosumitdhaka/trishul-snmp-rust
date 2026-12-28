"""Temporary, unprivileged Stage C37 experiment. No product sources in this commit."""
import hashlib,json,os,pathlib,re,shutil,statistics,subprocess,sys
P=pathlib.Path; root=P.cwd(); out=P(os.environ["RUNNER_TEMP"])/"c37-layout-evidence"; out.mkdir(exist_ok=True)
tmp=P(os.environ["RUNNER_TEMP"])/"c37-layout";tmp.mkdir()
H=root/".github/bench/c37-layout";base="e9b86e99f1416e86f644dfcf3c29ffca8bfbe3a2"
def cap(cmd,cwd=root):return subprocess.check_output(cmd,cwd=cwd,text=True).strip()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def logrun(cmd,name,wd,ok=True):
 print("+",wd,*cmd,flush=True)
 with (out/name).open("w") as f:
  if "--message-format=json" in cmd:
   with (out/(name+".stderr")).open("w") as err:r=subprocess.run(cmd,cwd=wd,stdout=f,stderr=err,text=True)
  else:r=subprocess.run(cmd,cwd=wd,stdout=f,stderr=subprocess.STDOUT,text=True)
 if ok and r.returncode:
  for path in [out/name,out/(name+".stderr")]:
   if path.exists():print(path.read_text()[-4000:],flush=True)
  raise RuntimeError(f"{name}: {r.returncode}")
 return r.returncode
def unique(p,old,new):
 t=p.read_text();assert t.count(old)==1,(p,old,t.count(old));p.write_text(t.replace(old,new,1))
def wt(name):
 d=tmp/name;subprocess.run(["git","worktree","add","--detach",str(d),base],check=True);assert cap(["git","rev-parse","HEAD"],d)==base;return d
files=["src/types/oid.rs","src/codec/types_codec.rs"]
guards={"src/types/oid.rs":("Oid",56),"src/types/varbind.rs":("VarBind",104)}
def orig(f):return subprocess.check_output(["git","show",base+":"+f],cwd=root)
def change14(d):
 for f in files:unique(d/f,"const INLINE_ARCS: usize = 12;","const INLINE_ARCS: usize = 14;")
def logpatch(d,name): (out/name).write_text(cap(["git","diff","--","src"],d)+"\n")
def verify_sources(d,n,replacements=None):
 replacements=replacements or {}
 for f in set(files)|set(guards):
  expected=orig(f).decode()
  if f in files:
   token="const INLINE_ARCS: usize = 12;"
   assert expected.count(token)==1;expected=expected.replace(token,f"const INLINE_ARCS: usize = {n};")
  if f in replacements:
   a,b=replacements[f];assert expected.count(a)==1;expected=expected.replace(a,b,1)
  assert (d/f).read_bytes()==expected.encode(),(d,f)
  print("SOURCE",d/f,sha(d/f),cap(["git","hash-object",f],d),flush=True)
 changed=cap(["git","diff","--name-only","--","src"],d).splitlines()
 assert sorted(changed)==sorted((set(files) if n==14 else set())|set(replacements)),(changed,n,replacements)
 assert sha(d/"Cargo.lock")==sha(root/"Cargo.lock")
 assert cap(["git","rev-parse","HEAD"],d)==base
def fresh_target(label):
 # Cargo versions supporting build.build-dir may otherwise separate intermediates
 # from target-dir. Explicitly isolate both (and disable any compiler wrappers).
 d=tmp/("target-"+label);assert not d.exists(),d
 os.environ.update(CARGO_TARGET_DIR=str(d),CARGO_BUILD_TARGET_DIR=str(d),
                   CARGO_BUILD_BUILD_DIR=str(d),CARGO_INCREMENTAL="0",
                   RUSTC_WRAPPER="",RUSTC_WORKSPACE_WRAPPER="",CARGO_TERM_COLOR="never")
 print("FRESH TARGET & BUILD DIRECTORY",label,d,flush=True);return d
def messages(name):
 for line in (out/name).read_text().splitlines():
  if line.lstrip().startswith("{"):
   yield json.loads(line)
def core_id(d):
 # Cargo's own metadata ties the manifest AND source to the detached checkout.
 meta=json.loads(cap(["cargo","metadata","--format-version","1","--no-deps","--locked","--manifest-path",str(d/"Cargo.toml")],d))
 matches=[p for p in meta["packages"] if P(p["manifest_path"]).resolve()==(d/"Cargo.toml").resolve()]
 assert len(matches)==1 and matches[0]["name"]=="trishul-snmp",(d,matches)
 pkg=matches[0];targets=[t for t in pkg["targets"] if "lib" in t["kind"] and P(t["src_path"]).resolve()==(d/"src/lib.rs").resolve()]
 assert len(targets)==1,(d,pkg["targets"])
 return pkg["id"],targets[0]["name"]
def is_core(j,d,identity):
 return (j.get("package_id")==identity[0] and j.get("target",{}).get("name")==identity[1]
         and P(j["target"]["src_path"]).resolve()==(d/"src/lib.rs").resolve()
         and ("manifest_path" not in j or P(j["manifest_path"]).resolve()==(d/"Cargo.toml").resolve()))
def record_compile(d,name,td):
 identity=core_id(d);outlibs=[];seen=[]
 for j in messages(name):
  if j.get("reason")!="compiler-artifact":continue
  if j.get("target",{}).get("name")==identity[1]:seen.append((j.get("package_id"),j["target"].get("src_path"),j.get("fresh")))
  if not is_core(j,d,identity):continue
  assert j["fresh"] is False,j
  for file in j["filenames"]:
   p=P(file).resolve(strict=True);assert p.is_file() and p.is_relative_to(td.resolve()),p
   outlibs.append([str(p),sha(p)])
 assert outlibs,(d,name,identity,seen,"No newly built core artifact from this worktree in isolated target")
 print("CORE ARTIFACTS",d/"Cargo.toml",sha(d/"Cargo.toml"),sha(d/"src/lib.rs"),identity,json.dumps(outlibs),flush=True)
 return outlibs
def cargo(d,sub,opts,log,ok=True):
 return logrun(["cargo",sub,"--manifest-path",str(d/"Cargo.toml"),*globs,*opts],log,d,ok)
def remove_target(td):
 assert td.parent==tmp and td.name.startswith("target-") and td.is_dir()
 shutil.rmtree(td)
def guard_sites(m,d):
 # rustc may locate a primary span inside assert!; follow its real call site.
 matches=set()
 for s in m["spans"]:
  if not s.get("is_primary"):continue
  while s:
   p=(d/P(s["file_name"])).resolve()
   if p.is_relative_to(d.resolve()) and (f:=str(p.relative_to(d.resolve()))) in guards:
    t,bound=guards[f];assertion=f"const _: () = assert!(std::mem::size_of::<{t}>() <= {bound});"
    lines=p.read_text().splitlines()[s["line_start"]-1:s["line_end"]]
    if assertion in [line.strip() for line in lines]:matches.add(f)
   s=(s.get("expansion") or {}).get("span")
 return matches
previous="2cb9cfa45adc3cf0ffb6508a19a299acd4d95ecc"
assert cap(["git","rev-parse","HEAD^"])==previous and cap(["git","rev-parse","HEAD^^"])=="a8170e8926a32d11701b8c12824b77f604aed9c2" and cap(["git","rev-parse","HEAD^^^"])==base
changes=cap(["git","diff","--name-only",base,"HEAD"]).splitlines()
assert set(changes)=={".github/workflows/stage-c37-layout.yml",*[".github/bench/c37-layout/"+n for n in ("driver.py","probe.rs","allocator.rs")]},changes
ap=sorted(os.sched_getaffinity(0));assert len(ap)>=2;os.sched_setaffinity(0,ap[:2]);mask=sorted(os.sched_getaffinity(0))
flags=os.environ.get("RUSTFLAGS","");globs=["--locked","--release","--all-features","-p","trishul-snmp"]
meta={"base":base,"head":cap(["git","rev-parse","HEAD"]),"changes":changes,"affinity":mask,"runner":cap(["uname","-a"]),"cpu":cap(["lscpu"]),"rust":cap(["rustc","-vV"]),"cargo":cap(["cargo","-V"]),"flags":flags,"cargo_args":globs,"lock_sha256":sha(root/"Cargo.lock"),"helper_sha256":{p.name:sha(p) for p in H.iterdir() if p.is_file()},"pairs":["AB","BA"]*3,"tokio_threads":2,"apc_length_source":"https://github.com/networkupstools/nut/blob/ef4de71aeb48f2f63ae06498ad6a6f2679ec6a3f/drivers/apc-mib.c","apc_unique_literal_lengths":{"13":4,"14":61,"16":9,"18":48},"synthetic_mix_1000":[[2,5],[9,235],[12,200],[13,250],[14,250],[32,50],[128,10]],"warning":"Driver literal lengths are not observed polling frequencies. Both layouts use synthetic inputs. No external service or hardware was polled."}
meta["excluded_prior_runs"]={"52254670704":"Shared outputs: both binaries acted as capacity 12. Invalid.","52263978521":"Stopped at a human verbose-text verifier after stock12 check; no 14 measurement."}
(out/"metadata.json").write_text(json.dumps(meta,indent=2))
a=wt("A");g=wt("B-stock");change14(g);verify_sources(a,12);verify_sources(g,14)
logpatch(g,"two-thresholds-only.patch")
assert sum(l.startswith("+") and not l.startswith("+++") for l in (out/"two-thresholds-only.patch").read_text().splitlines())==2
td=fresh_target("guard12")
cargo(a,"check",["--lib","--message-format=json"],"stock12-check.txt")
assert record_compile(a,"stock12-check.txt",td)
cargo(a,"test",["--lib","size_of_oid_is_at_most_56","--","--nocapture"],"stock12-bound-test.txt")
assert re.search(r"test result: ok\. 1 passed",(out/"stock12-bound-test.txt").read_text())
remove_target(td)
td=fresh_target("stock14")
rc=cargo(g,"check",["--lib","--message-format=json"],"stock14-check.jsonl",False)
assert rc!=0,"UNEXPECTED independent 14 stock build passed: STOP; do not label results"
identity=core_id(g);err=[j for j in messages("stock14-check.jsonl") if j.get("reason")=="compiler-message" and j["message"].get("level")=="error"];assert err
rendered="\n".join(j["message"].get("rendered") or j["message"]["message"] for j in err)
(out/"stock14-errors.txt").write_text(rendered);print(rendered,flush=True)
issues=[]
for j in err:
 m=j["message"];assert is_core(j,g,identity),j
 if m.get("code") is None and not m.get("spans") and re.fullmatch(r"aborting due to \d+ previous errors?",m["message"]):continue
 assert (m.get("code") or {}).get("code")=="E0080",m
 sites=guard_sites(m,g);assert len(sites)==1,(m,sites)
 issues.append(sites.pop())
assert "src/types/oid.rs" in issues and len(set(issues))==len(issues),issues
remove_target(td)
# ONLY the detached measurement build inverts an actually failed guard.
# Check exact equality via actual runtime widths across both independent binaries.
b=wt("B-diag");change14(b);diag={}
for f in issues:
 t,bound=guards[f];diag[f]=(f"const _: () = assert!(std::mem::size_of::<{t}>() <= {bound});",f"const _: () = assert!(std::mem::size_of::<{t}>() > {bound});")
 unique(b/f,*diag[f])
verify_sources(b,14,diag);logpatch(b,"diagnostic-measurement-only.patch")
td=fresh_target("diag14");cargo(b,"check",["--lib","--message-format=json"],"diagnostic-check.txt")
assert record_compile(b,"diagnostic-check.txt",td);remove_target(td)
decision={"stock14_exit":rc,"failing_stock_guards":issues,"stock12_bound_intact":True,"shipping":"retain 12; no threshold or size-bound change is part of this PR","stock14_patch_sha256":sha(out/"two-thresholds-only.patch"),"diagnostic_overlay_sha256":sha(out/"diagnostic-measurement-only.patch")}
print("STOCK GATE",json.dumps(decision),flush=True);(out/"stock-gate.json").write_text(json.dumps(decision,indent=2))
bins={};ident={};hashes={}
for arm,d,n in [("A",a,12),("B",b,14)]:
 verify_sources(d,n,diag if n==14 else None)
 x=d/"examples";parts=x/"c37parts";parts.mkdir(parents=True);shutil.copy(H/"allocator.rs",parts);shutil.copy(H/"probe.rs",parts)
 for name,pre in [("timing","const COUNT:bool=false;mod counter {pub fn calibrate(){} pub fn measure(_:impl FnMut())->[u64;4]{unreachable!()}}"),("alloc",'const COUNT:bool=true;#[path="c37parts/allocator.rs"] mod counter;')]:
  (x/f"c37_{name}.rs").write_text(pre+'\n#[path="../benches/support/mib_fixture.rs"] mod fixture;\ninclude!("c37parts/probe.rs");\n')
 td=fresh_target(f"perf{n}");cargo(d,"build",["--example","c37_timing","--example","c37_alloc","--message-format=json"],f"build-{arm}.txt")
 assert record_compile(d,f"build-{arm}.txt",td)
 bins[arm]={};ident[arm]={};hashes[arm]={}
 for name in ["timing","alloc"]:
  path=tmp/f"{name}-{arm}";shutil.copy2(td/"release/examples"/f"c37_{name}",path);bins[arm][name]=path;hashes[arm][name]=sha(path)
  rows=[json.loads(l) for l in cap([str(path),"identity"]).splitlines()]
  assert [r["arcs"] for r in rows]==[12,13,14,32],rows
  assert [r["inline"] for r in rows]==[k<=n for k in [12,13,14,32]],rows
  for r in rows:
   for f,field in [("src/types/oid.rs","oid_bytes"),("src/types/varbind.rs","varbind_bytes")]:
    bound=guards[f][1];assert r[field]>0 and (r[field]>bound)==(arm=="B" and f in issues),(arm,f,r,issues)
   if name=="alloc":
    assert r["clone_counts"]==([0,0,0,0] if r["arcs"]<=n else [1,4*r["arcs"],0,0]),r
   else:assert r["clone_counts"] is None
  ident[arm][name]=rows;print("BINARY IDENTITY",arm,name,hashes[arm][name],json.dumps(rows),flush=True)
 remove_target(td)
widths={}
for arm in ("A","B"):
 widths[arm]={}
 for field in ("oid_bytes","varbind_bytes"):
  observed={r[field] for rows in ident[arm].values() for r in rows};assert len(observed)==1,(arm,field,observed)
  widths[arm][field]=observed.pop()
decision["observed_widths_bytes"]=widths
(out/"stock-gate.json").write_text(json.dumps(decision,indent=2));print("VERIFIED WIDTHS",json.dumps(widths),flush=True)
for exe in ("timing","alloc"):assert hashes["A"][exe]!=hashes["B"][exe]
(out/"treatment-identity.json").write_text(json.dumps({"sha256":hashes,"identity":ident},indent=2))
with (out/"raw.jsonl").open("w") as raw:
 def emit(arm,p,name,args):
  cmd=[str(bins[arm][name]),*args];data=cap(cmd).splitlines();assert data
  for line in data:
   j=json.loads(line);j.update(arm=arm,pair=p,mode=name);raw.write(json.dumps(j,separators=(",",":"))+"\n")
  raw.flush()
 for arm in ["A","B"]:emit(arm,-1,"timing",["sizes"])
 for p,order in enumerate(meta["pairs"]):
  print("Paired block",p,order,flush=True)
  for arm in order:
   emit(arm,p,"timing",["micro"]);emit(arm,p,"alloc",["micro"])
   for c in ["short","mix","apc_lengths","heavy"]:emit(arm,p,"timing",["dense",c])
   for c in ["short","heavy"]:emit(arm,p,"timing",["walk",c])
raw=[json.loads(l) for l in (out/"raw.jsonl").read_text().splitlines()]
for x in raw:
 if x["kind"]=="sizes":print("LAYOUT",json.dumps(x))
 if x["kind"]=="alloc" and x["op"]=="clone" and x["cohort"] in ("12","13","14","32"):
  assert x["alloc_calls"]==x["n"]*int(int(x["cohort"])>(12 if x["arm"]=="A" else 14)),x
for p in range(6):
 achecks=sorted((x["cohort"],x["wire_digest"],x["items"]) for x in raw if x["kind"]=="fixture" and x["pair"]==p and x["arm"]=="A")
 bchecks=sorted((x["cohort"],x["wire_digest"],x["items"]) for x in raw if x["kind"]=="fixture" and x["pair"]==p and x["arm"]=="B");assert len(achecks)==18 and achecks==bchecks
def value(x):
 k=x["kind"]
 if k=="time":return {"ns_per_op":statistics.median(x["batch_ns"])/x["n"]}
 if k=="alloc":return {v:x[v]/x["n"] for v in ["alloc_calls","alloc_bytes","realloc_calls","realloc_bytes"]}
 if k=="walk":
  s=sorted(x["whole_walk_ns"]);assert len(s)==32
  return {"batch_p50_ms":statistics.median(s)/1e6,"batch_p95_ms":s[30]/1e6,"rows_per_s":32*200*1e9/sum(s),"requests":x["requests_preflight"],"responses":x["responses_preflight"],"peak_rss_kib":x["peak_rss_kib"]}
 if k=="dense":return {v:x[v] for v in ["rows","checksum","vec_capacity_bytes","before_rss_kib","retained_rss_kib","peak_rss_kib"]}
 return {}
groups={}
for x in raw:
 for metric,n in value(x).items():groups.setdefault((x["kind"],x.get("op",""),x["cohort"],metric),{}).setdefault(x["pair"],{})[x["arm"]]=n
summary=[]
for (k,op,c,m),pairs in sorted(groups.items()):
 assert len(pairs)==6 and all(set(v)=={"A","B"} for v in pairs.values())
 ab=[(pairs[p]["A"],pairs[p]["B"]) for p in range(6)];rat=[(b/a-1)*100 for a,b in ab if a]
 if m in ("rows","checksum","requests","responses"):assert all(a==b for a,b in ab)
 summary.append({"kind":k,"op":op,"cohort":c,"metric":m,"pairs":ab,"median_A":statistics.median(x[0] for x in ab),"median_B":statistics.median(x[1] for x in ab),"paired_delta_pct_median_range":([statistics.median(rat),min(rat),max(rat)] if len(rat)==6 else None)})
(out/"summary.json").write_text(json.dumps(summary,indent=2));print("Records",len(raw),"raw_sha256",sha(out/"raw.jsonl"),"summary_sha256",sha(out/"summary.json"))
for row in summary:
 if (row["kind"]=="time" and (row["cohort"] in ("12","13","14","mix","apc_lengths") or row["op"]=="mib_5k")) or (row["kind"]=="alloc" and row["op"]=="clone" and row["metric"]=="alloc_calls") or (row["kind"]=="dense" and row["metric"] in ("vec_capacity_bytes","retained_rss_kib")) or (row["kind"]=="walk" and row["metric"] in ("batch_p50_ms","batch_p95_ms","requests")):print("CELL",json.dumps(row))
