"""Predeclared combined-source comparison: fixed, public synthetic fixture only.
Six independently started AB/BA process pairs, per-op percentiles, not percentiles of block means.
Report every excursion; flagged scopes require review, never silently retry or average away a regression.
"""
from pathlib import Path
import csv, json, statistics, subprocess, sys

bins,out=map(Path,sys.argv[1:3]); cpu=sys.argv[3]
grid=[(p,'auth',1) for p in ('connect-cold','connect-hit','rediscover','new-empty','new-ku','new-both','request-get')]
grid += [('ku-hit',m,w) for m in ('auth','aes') for w in (1,16)]
grid += [('ku-miss',m,1) for m in ('auth','aes')]
grid += [('wrap',m,w) for m in ('none','auth','aes','des3') for w in (1,16)]
grid += [('fleet-same','auth',16),('fleet-distinct','aes',16)]
assert len(grid)==len(set(grid))==23
cols='pair order arm counting panel mode varbinds validated expected_replies validation_failures transport_drop_counter allocated_calls requested_bytes ns_sum wall_ns p50_ns p95_ns p99_ns ops_per_measured_second process_maxrss_kib'.split()

def dumps(o):return json.dumps(o,separators=(',',':'),allow_nan=False)
def expected_replies(p,n):
 if p.startswith('fleet-'):return n+4
 if p in ('new-empty','new-ku','connect-cold','rediscover'):return 2*n+2
 if p in ('connect-hit','new-both','request-get'):return n+2
 return 0

raw={}
with (out/'raw.jsonl').open('w') as f,(out/'raw.csv').open('w',newline='') as cf:
 w=csv.DictWriter(cf,fieldnames=cols);w.writeheader()
 for i in range(6):
  order='AB' if i%2==0 else 'BA'
  for panel,mode,width in grid[i:]+grid[:i]:
   for kind in ('plain','alloc'):
    expensive=panel in ('new-empty','ku-miss')
    # Immutable adjudication probe applies 2,048 untimed/validated warmups to
    # the previously noisy 16-VB fresh auth-hit timing panel at 120k.
    n=(4096 if expensive else (120000 if (panel,mode,width)==('ku-hit','auth',16) else 20000)) if kind=='plain' else (96 if expensive else 512)
    for arm in order:
     rss=out/'last-rss.txt'
     p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,str(bins/(arm+'-'+kind)),panel,mode,str(width),str(n)],check=True,capture_output=True,text=True)
     r=json.loads(p.stdout)
     assert r['validated']==n and r['mode']==mode and r['panel']==panel and r['varbinds']==width and r['counting']==(kind=='alloc') and r['validation_failures']==0
     assert r['expected_replies']==expected_replies(panel,n)
     if kind=='alloc':
      for k in ('ns_sum','wall_ns','p50_ns','p95_ns','p99_ns'):r.pop(k)
     else:
      assert r.pop('allocated_calls')==r.pop('requested_bytes')==0
      assert r['p99_ns'] is not None
      r['ops_per_measured_second']=n*1e9/(r['wall_ns'] or r['ns_sum'])
     r.update(pair=i+1,order=order,arm=arm,process_maxrss_kib=int(rss.read_text()))
     assert not (set(r)-set(cols))
     raw[i,panel,mode,width,kind,arm]=r
     print('COMBINED_RAW '+dumps(r),flush=True);print(dumps(r),file=f,flush=True);w.writerow(r);cf.flush()
assert len(raw)==6*len(grid)*4
timing=['ops_per_measured_second','p50_ns','p95_ns','p99_ns','process_maxrss_kib']
with (out/'summary.jsonl').open('w') as f:
 for panel,mode,width in grid:
  for kind,metrics in (('plain',timing),('alloc',['allocated_calls','requested_bytes'])):
   for metric in metrics:
    av=[];bv=[];ratios=[]
    for i in range(6):
     a,b=[raw[i,panel,mode,width,kind,k] for k in 'AB']
     scale=a['validated'] if kind=='alloc' else 1
     av.append(a[metric]/scale);bv.append(b[metric]/scale)
     ratios.append(b[metric]/a[metric] if a[metric]!=0 else None)
    row=dict(panel=panel,mode=mode,width=width,metric=metric,baseline=statistics.median(av),candidate=statistics.median(bv),ratios=ratios)
    lim={'ops_per_measured_second':.95,'p95_ns':1.05,'p99_ns':1.10,'process_maxrss_kib':1.10}.get(metric)
    if lim is not None:
     bad=[i+1 for i,r in enumerate(ratios) if (r<lim if metric=='ops_per_measured_second' else r>lim)]
     row.update(threshold=lim,excursion_pairs=bad)
    print('COMBINED_SUM '+dumps(row),flush=True);print(dumps(row),file=f,flush=True)
print('COMBINED_TOTAL '+dumps(dict(processes=len(raw),timed_and_allocation_observations=sum(r['validated'] for r in raw.values()),validated_network_replies=sum(r['expected_replies'] for r in raw.values()),per_panel_pairs=6)))
