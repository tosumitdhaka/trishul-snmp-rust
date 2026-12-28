#!/usr/bin/env python3
"""Paired throughput/statistics are per completed operation; samples remain grouped by process."""
import json, math, os, pathlib, statistics as st, subprocess
ROOT=pathlib.Path(os.environ["ROOT"]); KIT=pathlib.Path(os.environ["KIT"]); DEST=ROOT/"evidence"
arms=("A","B")
panels=[
 ("native","mib-exact",100000,1000),("native","mib-prefix",100000,1000),("native","mib-miss",100000,1000),
 ("native","fleet-one",32768,2048),("native","fleet-same",32768,2048),("native","fleet-distinct",32768,2048),
 ("python","get-many",20000,512),("python","poll-one",20000,512),("python","poll-64",8192,128),
 ("python","decode-text",8192,64),("python","decode-mixed",8192,64),("python","decode-none",8192,64)]
if all((ROOT/x/"sensitivity-time").is_file() for x in arms):
    panels.extend(("sensitivity",p,n,0) for p,n in [("mib-exact",100000),("mib-miss",100000),("fleet-same",32768),("fleet-distinct",32768)])
def enabled(family,mode):
    if mode=="time": return True
    if family=="native":return True
    return family=="python" and all((ROOT/x/"py-count"/"bin"/"python").is_file() for x in arms)
def cmd(arm,family,mode,panel,n):
    home=ROOT/arm
    if family=="python":return [str(home/("py-"+mode)/"bin"/"python"),"-I",str(KIT/"python_probe.py"),panel,str(n)]
    return [str(home/(family+"-"+mode)),panel,str(n)]
def num(x):return isinstance(x,(int,float)) and math.isfinite(x) and x>=0
def write(f,s):f.write(json.dumps(s,separators=(",",":"),sort_keys=True)+"\n");f.flush()
rows=[];invalid={}
with (DEST/"raw.jsonl").open("w") as out, (DEST/"errors.jsonl").open("w") as errout:
  for pair in range(1,7):
    rot=(pair-1)*3 % len(panels); seq=panels[rot:]+panels[:rot]
    order="AB" if pair%2 else "BA"
    for fam,panel,nt,nc in seq:
      if (fam,panel) in invalid:continue
      for mode,n in (("time",nt),("count",nc)):
        if not enabled(fam,mode) or not n: continue
        for arm in order:
          prefix=f"{pair}-{fam}-{panel}-{mode}-{arm}"
          rssfile=ROOT/"scratch"/(prefix+".rss")
          env=dict(os.environ,ARM=arm,VERSION="0.2.4" if arm=="A" else "0.2.5",MODE=mode,OUT=str(ROOT/arm),ARM_ROOT=str(ROOT/(arm+"-src")),PYTHONHASHSEED="0")
          res=subprocess.run(["/usr/bin/time","-f","%M","-o",str(rssfile),*cmd(arm,fam,mode,panel,n)],env=env,text=True,capture_output=True,timeout=1200)
          try:
            if res.returncode:raise ValueError(f"probe exited {res.returncode}")
            line=res.stdout.strip().splitlines()[-1]; raw=json.loads(line)
            assert raw["validated"]==n and raw.get("errors",0)==0, "unexpected result/error count"
            if mode=="time":
              assert num(raw["wall_ns"]) and raw["wall_ns"]>0
              assert all(num(raw[k]) for k in ["p50_ns","p95_ns","p99_ns"])
              assert raw["p50_ns"]<=raw["p95_ns"]<=raw["p99_ns"]
            else:assert num(raw["allocations"]) and num(raw["requested_bytes"])
            rss=int(rssfile.read_text().strip());assert rss>0
          except Exception as e:
            bad=dict(pair=pair,order=order,panel=panel,family=fam,mode=mode,arm=arm,reason=str(e),exit=res.returncode)
            invalid[fam,panel]=bad;write(errout,bad); print("RELEASE_INVALID",json.dumps(bad),flush=True)
            # Never extrapolate from partial/incorrect work.
            break
          units=raw.get("units_per_sample",1)
          assert num(units) and units>0
          row=dict(raw,pair=pair,order=order,arm=arm,family=fam,panel=panel,mode=mode,rss_kib=rss,units_per_sample=units)
          if mode=="time":row["rate_per_s"]=units*n*1e9/raw["wall_ns"]
          else:
            for k in ("allocations","requested_bytes","reallocs","reallocated_bytes"):
              if num(raw.get(k)): row[k+"_per_sample"]=raw[k]/n
          write(out,row);rows.append(row);print("RELEASE_RAW",json.dumps(row,separators=(",",":")),flush=True)
        if (fam,panel) in invalid:break
summ=[]
with (DEST/"summary.jsonl").open("w") as out:
  for fam,panel,nt,nc in panels:
    if (fam,panel) in invalid:continue
    for mode in ["time","count"]:
      if not enabled(fam,mode) or (mode=="count" and not nc):continue
      rs={(r["pair"],r["arm"]):r for r in rows if (r["family"],r["panel"],r["mode"])==(fam,panel,mode)}
      assert len(rs)==12
      metrics=["rate_per_s","p50_ns","p95_ns","p99_ns","rss_kib"] if mode=="time" else ["allocations_per_sample","requested_bytes_per_sample","reallocs_per_sample","reallocated_bytes_per_sample"]
      for m in metrics:
        if not all(num(r.get(m)) for r in rs.values()):continue
        aa=[rs[i,"A"][m] for i in range(1,7)];bb=[rs[i,"B"][m] for i in range(1,7)]
        ratios=[(b/a if a else None) for a,b in zip(aa,bb)]; rr=[x for x in ratios if x is not None]
        t={"rate_per_s":.95,"p95_ns":1.05,"p99_ns":1.10,"rss_kib":1.10}.get(m)
        ex=[i for i,x in enumerate(ratios,1) if x is not None and t is not None and ((x<t) if m=="rate_per_s" else (x>t))]
        s=dict(family=fam,panel=panel,mode=mode,metric=m,baseline=st.median(aa),candidate=st.median(bb),ratios=ratios,paired_median=(st.median(rr) if rr else None),threshold=t,excursion_pairs=ex)
        write(out,s);summ.append(s);print("RELEASE_SUM",json.dumps(s,separators=(",",":")),flush=True)
total=dict(rows=len(rows),summaries=len(summ),valid_panels=len(panels)-len(invalid),invalid=list(invalid.values()),timed_samples=sum(r["validated"] for r in rows if r["mode"]=="time"),allocation_samples=sum(r["validated"] for r in rows if r["mode"]=="count"))
print("RELEASE_TOTAL",json.dumps(total),flush=True);(DEST/"total.json").write_text(json.dumps(total,indent=2))
if invalid:raise SystemExit("one or more panels invalid; no ratio for these panels")
