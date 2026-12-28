"""Matched six-pair D3 measurements. Timing/alloc/RSS use distinct processes; fleet throughput is wall-clock."""
from pathlib import Path
import json,statistics,subprocess,sys
bins,out=map(Path,sys.argv[1:3]); cpu=sys.argv[3]
grid=[('ku-hit',mode,vb) for mode in ('auth','aes') for vb in (1,16)]
grid += [('ku-miss',mode,1) for mode in ('auth','aes')]
grid += [('wrap',mode,1) for mode in ('auth','aes')]
grid += [(p,'auth',1) for p in ('new-both','new-engine','new-ku','new-empty','request-get')]
grid += [('fleet-same','aes',16)]
raw=[]
with (out/'raw.jsonl').open('w') as f:
 for i in range(6):
  order='AB' if i%2==0 else 'BA'
  for panel,mode,width in grid[i:]+grid[:i]:
   for kind in ('plain','alloc'):
    expensive=panel in ('ku-miss','new-engine','new-empty')
    n=(4096 if expensive else 20000) if kind=='plain' else (96 if expensive else 512)
    for arm in order:
     rss=out/'last-rss.txt'
     p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,
        str(bins/(arm+'-'+kind)),panel,mode,str(width),str(n)],check=True,capture_output=True,text=True)
     r=json.loads(p.stdout)
     assert r['validated']==n and r['mode']==mode and r['panel']==panel and r['counting']==(kind=='alloc') and r['validation_failures']==0
     expected=(n+4 if panel.startswith('fleet-') else (n*2+2 if panel in ('new-ku','new-empty') else (n+2 if panel in ('request-get','new-both','new-engine') else 0)))
     assert r['expected_replies']==expected
     if kind=='alloc':
      for key in ('ns_sum','wall_ns','p50_ns','p95_ns','p99_ns'): r.pop(key)
     else:
      assert r.pop('allocated_calls')==r.pop('requested_bytes')==0
      assert r['p99_ns'] is not None
      r['ops_per_measured_second']=n*1e9/(r['wall_ns'] or r['ns_sum'])
     r.update(pair=i+1,order=order,arm=arm,process_maxrss_kib=int(rss.read_text()))
     raw.append(r);print('D3_RAW '+json.dumps(r),flush=True);print(json.dumps(r),file=f,flush=True)
assert len(raw)==6*len(grid)*4
for panel,mode,width in grid:
 for counting,keys in ((False,['ops_per_measured_second','p50_ns','p95_ns','p99_ns','process_maxrss_kib']), (True,['allocated_calls','requested_bytes'])):
  for key in keys:
   ratios=[]; av=[]; bv=[]
   for i in range(1,7):
    a,b=[next(r for r in raw if (r['pair'],r['panel'],r['mode'],r['varbinds'],r['counting'],r['arm'])==(i,panel,mode,width,counting,k)) for k in 'AB']
    scale=a['validated'] if counting else 1
    av.append(a[key]/scale);bv.append(b[key]/scale)
    ratios.append(b[key]/a[key] if a[key] else None)
   print('D3_SUM '+json.dumps(dict(panel=panel,mode=mode,width=width,metric=key,base=statistics.median(av),candidate=statistics.median(bv),ratios=ratios)),flush=True)
