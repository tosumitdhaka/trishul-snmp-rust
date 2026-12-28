"""Temporary, unprivileged Stage C37 experiment. No product sources in this commit."""
import hashlib,json,os,pathlib,re,shutil,statistics,subprocess,sys
P=pathlib.Path; root=P.cwd(); out=P(os.environ["RUNNER_TEMP"])/"c37-layout-evidence"; out.mkdir(exist_ok=True)
tmp=P(os.environ["RUNNER_TEMP"])/"c37-layout";tmp.mkdir()
H=root/".github/bench/c37-layout";base="e9b86e99f1416e86f644dfcf3c29ffca8bfbe3a2"
def cap(cmd,cwd=root):return subprocess.check_output(cmd,cwd=cwd,text=True).strip()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def logrun(cmd,name,wd,ok=True):
 print("+",wd,*cmd,flush=True)
 with (out/name).open("w") as f:r=subprocess.run(cmd,cwd=wd,stdout=f,stderr=subprocess.STDOUT,text=True)
 if ok and r.returncode:
  print((out/name).read_text()[-4000:],flush=True);raise RuntimeError(f"{name}: {r.returncode}")
 return r.returncode
def unique(p,old,new):
 t=p.read_text();assert t.count(old)==1,(p,old,t.count(old));p.write_text(t.replace(old,new,1))
def wt(name):
 d=tmp/name;subprocess.run(["git","worktree","add","--detach",str(d),base],check=True);assert cap(["git","rev-parse","HEAD"],d)==base;return d
def change14(d):
 for f in ["src/types/oid.rs","src/codec/types_codec.rs"]:unique(d/f,"const INLINE_ARCS: usize = 12;","const INLINE_ARCS: usize = 14;")
def logpatch(d,name): (out/name).write_text(cap(["git","diff","--","src"],d)+"\n")
assert cap(["git","rev-parse","HEAD^"])==base
changes=cap(["git","diff","--name-only",base,"HEAD"]).splitlines()
assert changes and all(n.startswith(".github/bench/c37-layout/") or n==".github/workflows/stage-c37-layout.yml" for n in changes),changes
ap=sorted(os.sched_getaffinity(0));assert len(ap)>=2;os.sched_setaffinity(0,ap[:2]);mask=sorted(os.sched_getaffinity(0))
flags=os.environ.get("RUSTFLAGS","");globs=["--locked","--release","--all-features","-p","trishul-snmp"]
meta={"base":base,"head":cap(["git","rev-parse","HEAD"]),"changes":changes,"affinity":mask,"runner":cap(["uname","-a"]),"cpu":cap(["lscpu"]),"rust":cap(["rustc","-vV"]),"cargo":cap(["cargo","-V"]),"flags":flags,"cargo_args":globs,"lock_sha256":sha(root/"Cargo.lock"),"helper_sha256":{p.name:sha(p) for p in H.iterdir() if p.is_file()},"pairs":["AB","BA"]*3,"tokio_threads":2,"apc_length_source":"https://github.com/networkupstools/nut/blob/ef4de71aeb48f2f63ae06498ad6a6f2679ec6a3f/drivers/apc-mib.c","apc_unique_literal_lengths":{"13":4,"14":61,"16":9,"18":48},"synthetic_mix_1000":[[2,5],[9,235],[12,200],[13,250],[14,250],[32,50],[128,10]],"warning":"Driver literal lengths are not observed polling frequencies. Both layouts use synthetic inputs. No external service or hardware was polled."}
(out/"metadata.json").write_text(json.dumps(meta,indent=2))
# Build stock12 before stock14; retain every original guard in both worktrees.
a=wt("A");g=wt("B-stock");change14(g);logpatch(g,"two-thresholds-only.patch")
assert len([l for l in (out/"two-thresholds-only.patch").read_text().splitlines() if l.startswith("+") and not l.startswith("+++")])==2
os.environ["CARGO_TARGET_DIR"]=str(tmp/"guard-target")
logrun(["cargo","check","--lib",*globs],"stock12-check.txt",a)
# stock Oid bound test is real and is NOT modified or run under relaxed guards.
logrun(["cargo","test","--lib",*globs,"size_of_oid_is_at_most_56","--","--nocapture"],"stock12-bound-test.txt",a)
assert re.search(r"test result: ok\. 1 passed", (out/"stock12-bound-test.txt").read_text())
rc=logrun(["cargo","check","--lib",*globs,"--message-format=json"],"stock14-check.jsonl",g,False)
guards={"src/types/oid.rs":("Oid",56),"src/types/varbind.rs":("VarBind",104)}
def errors(file):
 result=[]
 for line in (out/file).read_text().splitlines():
  if not line.startswith("{"):continue
  j=json.loads(line)
  if j.get("reason")=="compiler-message" and j["message"]["level"]=="error":result.append(j["message"])
 return result
b=wt("B-diag");change14(b);issues=[]
if rc:
 for m in errors("stock14-check.jsonl"):
  paths={s["file_name"] for s in m["spans"] if s["is_primary"]};assert len(paths)==1,m;f=next(iter(paths));assert f in guards and m["code"]["code"]=="E0080",m
  typ,bound=guards[f];exact=f"const _: () = assert!(std::mem::size_of::<{typ}>() <= {bound});";assert exact in m["rendered"],m;issues.append(f)
 assert issues and len(set(issues))==len(issues),issues
 (out/"stock14-errors.txt").write_text("\n".join(m["rendered"] for m in errors("stock14-check.jsonl")))
 print((out/"stock14-errors.txt").read_text(),flush=True)
 # Ask rustc to report actual widths for only the failed layout assertions, in
 # the disposable diagnostic tree. Do not change the bound unit test.
 for f in issues:
  t,bound=guards[f];unique(b/f,f"const _: () = assert!(std::mem::size_of::<{t}>() <= {bound});",f"const _: [(); {bound}] = [(); std::mem::size_of::<{t}>()];")
 logpatch(b,"diagnostic-width-readout.patch")
 assert logrun(["cargo","check","--lib",*globs,"--message-format=json"],"width-readout.jsonl",b,False)!=0
 seen=set()
 for m in errors("width-readout.jsonl"):
  f=next(s["file_name"] for s in m["spans"] if s["is_primary"]);assert f in issues and m["code"]["code"]=="E0308",m
  t,bound=guards[f];match=re.search(r"(?:array with a size of|expected an array with a size of) "+str(bound)+r".*?(?:with a size of|size is) (\d+)",m["rendered"],re.S)
  assert match,m["rendered"];actual=int(match[1]);assert bound<actual<=bound+16,(bound,actual)
  unique(b/f,f"const _: [(); {bound}] = [(); std::mem::size_of::<{t}>()];",f"const _: () = assert!(std::mem::size_of::<{t}>() == {actual});");seen.add(f)
 assert set(issues)==seen
logpatch(b,"diagnostic-measurement-only.patch")
decision={"stock14_exit":rc,"failing_stock_guards":issues,"stock12_bound_intact":True,"shipping":"retain 12; no threshold or size-bound change is part of this PR","stock14_patch_sha256":sha(out/"two-thresholds-only.patch"),"diagnostic_overlay_sha256":sha(out/"diagnostic-measurement-only.patch")}
print("STOCK GATE",json.dumps(decision),flush=True);(out/"stock-gate.json").write_text(json.dumps(decision,indent=2))
bins={}
for arm,d in [("A",a),("B",b)]:
 assert sha(d/"Cargo.lock")==meta["lock_sha256"]
 # Identical injected probes, benchmark modules and locks. Independent binaries;
 # no allocator override compiled in the timing executable.
 x=d/"examples";parts=x/"c37parts";parts.mkdir(parents=True);shutil.copy(H/"allocator.rs",parts);shutil.copy(H/"probe.rs",parts)
 for name,pre in [("timing","const COUNT:bool=false;mod counter {pub fn calibrate(){} pub fn measure(_:impl FnMut())->[u64;4]{unreachable!()}}"),("alloc",'const COUNT:bool=true;#[path="c37parts/allocator.rs"] mod counter;')]:
  (x/f"c37_{name}.rs").write_text(pre+'\n#[path="../benches/support/mib_fixture.rs"] mod fixture;\ninclude!("c37parts/probe.rs");\n')
 os.environ["CARGO_TARGET_DIR"]=str(tmp/"probe-target")
 logrun(["cargo","build",*globs,"--example","c37_timing","--example","c37_alloc"],f"build-{arm}.txt",d)
 bins[arm]={}
 for name in ["timing","alloc"]:
  path=tmp/f"{name}-{arm}";shutil.copy2(tmp/"probe-target/release/examples"/f"c37_{name}",path);bins[arm][name]=path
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
 if (row["kind"]=="alloc" and row["op"]=="clone" and row["metric"]=="alloc_calls") or (row["kind"]=="dense" and row["metric"] in ("vec_capacity_bytes","retained_rss_kib")) or (row["kind"]=="walk" and row["metric"] in ("batch_p50_ms","batch_p95_ms","requests")):print("CELL",json.dumps(row))
