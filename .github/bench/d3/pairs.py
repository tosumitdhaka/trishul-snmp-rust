"""Retest every first-run panel with at least one predeclared threshold excursion with 12 balanced blocks and duplicate same-arm controls."""
from pathlib import Path
import json,statistics,subprocess,sys
bins,out=map(Path,sys.argv[1:3]); cpu=sys.argv[3]
panels=[("ku-hit","auth",16)]
rows=[]
with (out/'raw.jsonl').open('w') as f:
 for i in range(24):
  order='ABBA' if i%2==0 else 'BAAB'
  for panel,mode,width in (panels if i%2==0 else reversed(panels)):
   for slot,arm in enumerate(order):
    rss=out/'last-rss.txt';n=120000
    p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,str(bins/(arm+'-plain')),panel,mode,str(width),str(n)],check=True,capture_output=True,text=True)
    r=json.loads(p.stdout)
    assert r['validated']==n and r['counting']==False and r['validation_failures']==0
    assert r['panel']==panel and r['mode']==mode and r['p99_ns'] is not None
    assert r.pop('allocated_calls')==r.pop('requested_bytes')==0
    assert r['expected_replies']==(2*n+2 if panel in ('new-ku','new-empty') else n+2 if panel=='new-both' else 0)
    r.update(pair=i+1,order=order,slot=slot+1,arm=arm,process_maxrss_kib=int(rss.read_text()),ops_per_measured_second=n*1e9/(r['wall_ns'] or r['ns_sum']))
    rows.append(r);print('D3_RAW '+json.dumps(r),flush=True);print(json.dumps(r),file=f,flush=True)
assert len(rows)==96
for panel,mode,width in panels:
 for key in ['ops_per_measured_second','p50_ns','p95_ns','p99_ns','process_maxrss_kib']:
  ratios=[]; dup_a=[];dup_b=[]
  for i in range(1,25):
   a,b=[[r[key] for r in rows if (r['pair'],r['panel'],r['mode'],r['varbinds'],r['arm'])==(i,panel,mode,width,arm)] for arm in 'AB']
   assert len(a)==len(b)==2
   ratios.append(statistics.median(b)/statistics.median(a));dup_a.append(a[1]/a[0]);dup_b.append(b[1]/b[0])
  print('D3_SUM '+json.dumps(dict(panel=panel,mode=mode,width=width,metric=key,ratios=ratios,duplicate_a=dup_a,duplicate_b=dup_b)),flush=True)

# Predeclared descriptive interval for the paired median: order 7 and 18 of 24.
# Its binomial coverage is ~97.73% if independent blocks sample a common median;
# it is not a multi-machine confidence guarantee. Do NOT retry to pass.
for key in ['ops_per_measured_second','p95_ns','p99_ns','process_maxrss_kib']:
 ratios=[]
 for pair in range(1,25):
  aa,bb=[[r[key] for r in rows if r['pair']==pair and r['arm']==arm] for arm in 'AB']
  ratios.append(statistics.median(bb)/statistics.median(aa))
 s=sorted(ratios)
 print('D3_ADJUDICATION '+json.dumps(dict(metric=key,lower=s[6],median=statistics.median(s),upper=s[17],ratios=ratios)),flush=True)
