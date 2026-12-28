"""Each row is one fresh process; /usr/bin/time -v's equivalent %M is whole-process peak KiB.
Subsequent treatments must use the same harness in six alternating AB/BA pairs. D0 is baseline only.
"""
import json
import pathlib
import subprocess
import sys

bindir,out=map(pathlib.Path,sys.argv[1:])
grid=[(p,"auth",1,1024) for p in ("connect-cold","connect-hit","rediscover")]
grid += [("request-get","auth",1,10000),("ku-hit","auth",1,10000),("ku-miss","auth",1,128)]
grid += [("wrap",mode,vbs,10000) for mode in ("none","auth","aes","des3") for vbs in (1,16)]
grid += [("unwrap","aes",1,10000)]
with (out/"raw.jsonl").open("w") as log:
    for panel,mode,count,n in grid:
        for kind in ("plain","alloc"):
            samples=n if kind=="plain" else min(n,256)
            rss=out/"last-rss.txt"
            run=subprocess.run(["/usr/bin/time","-f","%M","-o",str(rss),str(bindir/kind),
                panel,mode,str(count),str(samples)],check=True,capture_output=True,text=True)
            row=json.loads(run.stdout)
            assert row["validated"]==samples and row["counting"]==(kind=="alloc")
            row["process_maxrss_kib"]=int(rss.read_text())
            if kind=="alloc":
                assert row["allocated_calls"]>0 and row["requested_bytes"]>0
                for key in ("ns_sum","p50_ns","p95_ns","p99_ns"): row.pop(key)
            else:
                assert row["allocated_calls"]==0 and row["requested_bytes"]==0
                for key in ("allocated_calls","requested_bytes"): row.pop(key)
                row["ops_per_measured_second"]=round(samples*1e9/row["ns_sum"],2)
            print(json.dumps(row),flush=True)
            print(json.dumps(row),file=log,flush=True)
