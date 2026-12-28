"""Predeclared one-shot attribution. No edits/reruns based on results.
Four immutable source arms. In each block, each cohort runs one balanced Williams
row and its reverse, producing two fresh processes per arm at mirrored positions.
24 blocks per cohort; 120,000 validated timed wraps after 2,048 validated
untimed warmups in the same session. Only fixed, synthetic, public inputs.
Within-block arm value is median of duplicates; compare 24 block ratios with
order statistics 7/median/18 (nominal 97.7% single-comparison conditional
median interval under independence; one runner, no multiplicity correction).
Throughput below .95, p95 above 1.05, p99 or whole-process max RSS above 1.10:
supported harm only if both interval ends cross; safe side only if both stay on
the safe side; otherwise unresolved. Show every point and duplicate discrepancy.
Primary: none/16. Controls: none/1, auth/16, AES/16. Identify an implicated
transition only if D/A is harmful, exactly one adjacent transition is harmful
for the same metric, other transitions are on the safe side and controls are
not contradictory. Otherwise HOLD for review. Original combined run retained.
"""
from pathlib import Path
import csv,json,statistics as st,subprocess,sys
bins,out=map(Path,sys.argv[1:3]); cpu=sys.argv[3]
rows=['ABDC','BCAD','CDBA','DACB']
assert len({r[j] for r in rows for j in [0]})==4
assert len({r[i:i+2] for r in rows for i in range(3)})==12
grid=[('none',16),('none',1),('auth',16),('aes',16)]
metrics=['ops_per_measured_second','p50_ns','p95_ns','p99_ns','process_maxrss_kib']
limits={'ops_per_measured_second':.95,'p95_ns':1.05,'p99_ns':1.10,'process_maxrss_kib':1.10}
def dump(obj): return json.dumps(obj,separators=(',',':'),allow_nan=False)
cols='block order slot arm mode varbinds validated warmup ns_sum p50_ns p95_ns p99_ns ops_per_measured_second process_maxrss_kib'.split()
raw={}
with (out/'raw.csv').open('w',newline='') as cf:
 w=csv.DictWriter(cf,fieldnames=cols);w.writeheader()
 for block in range(24):
  for idx in [(block+j)%4 for j in range(4)]:
   mode,width=grid[idx];row=rows[(block+idx)%4];order=row+row[::-1]
   for slot,arm in enumerate(order,1):
    rss=out/'last-rss.txt'
    p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,str(bins/arm),'wrap',mode,str(width),'120000'],check=True,capture_output=True,text=True)
    r=json.loads(p.stdout); assert r['panel']=='wrap' and r['mode']==mode and r['varbinds']==width and r['validated']==120000
    assert r['counting'] is False and r['allocated_calls']==r['requested_bytes']==r['expected_replies']==r['validation_failures']==0
    assert r['wall_ns'] is None and 0<r['p50_ns']<=r['p95_ns']<=r['p99_ns']
    v={k:r[k] for k in ('varbinds','mode','validated','ns_sum','p50_ns','p95_ns','p99_ns')}
    v.update(block=block+1,order=order,slot=slot,arm=arm,warmup=2048,ops_per_measured_second=r['validated']*1e9/r['ns_sum'],process_maxrss_kib=int(rss.read_text()))
    raw.setdefault((block,idx,arm),[]).append(v)
    w.writerow(v);cf.flush();print('ATTR_RAW '+dump(v),flush=True)
assert sum(map(len,raw.values()))==24*4*8 and all(len(v)==2 for v in raw.values())
with (out/'summary.jsonl').open('w') as f:
 for idx,(mode,width) in enumerate(grid):
  for name in ('BA','CB','DC','DA'):
   for metric in metrics:
    rs=[st.median(v[metric] for v in raw[b,idx,name[0]])/st.median(v[metric] for v in raw[b,idx,name[1]]) for b in range(24)]
    sr=sorted(rs);lo,mid,hi=sr[6],st.median(sr),sr[17];t=limits.get(metric)
    q=dict(mode=mode,width=width,comparison=name[0]+'/'+name[1],metric=metric,order7=lo,median=mid,order18=hi,ratios=rs,threshold=t)
    if t is not None:
     rate=metric=='ops_per_measured_second'
     q['excursion_blocks']=[i+1 for i,x in enumerate(rs) if (x<t if rate else x>t)]
     q['gate']='harm' if (hi<t if rate else lo>t) else ('safe-side' if (lo>=t if rate else hi<=t) else 'unresolved')
    print(dump(q),file=f,flush=True);print('ATTR_SUM '+dump(q),flush=True)
print('ATTR_TOTAL '+dump(dict(processes=768,validated_timed=92160000,validated_untimed=1572864,blocks_per_cohort=24,panels=4,arms=4)))
