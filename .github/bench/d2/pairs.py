"""Matched six-pair D2 measurements. Timing/alloc/RSS use distinct processes; fleet throughput is wall-clock."""
from pathlib import Path
import json,statistics,subprocess,sys
bins,out=map(Path,sys.argv[1:3]); cpu=sys.argv[3]
grid=[('wrap',mode,vb) for mode in ('none','auth','aes','des3') for vb in (1,16)]
grid += [(p,'auth',1) for p in ('wrap-long','adopt','request-get','connect-cold','connect-hit','rediscover')]
grid += [(p,mode,16) for p in ('fleet-same','fleet-distinct') for mode in ('auth','aes')]
raw=[]
with (out/'raw.jsonl').open('w') as f:
 for i in range(6):
  order='AB' if i%2==0 else 'BA'
  for panel,mode,width in grid[i:]+grid[:i]:
   for kind in ('plain','alloc'):
    n=30000 if kind=='plain' else 512
    for arm in order:
     rss=out/'last-rss.txt'
     p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,
        str(bins/(arm+'-'+kind)),panel,mode,str(width),str(n)],check=True,capture_output=True,text=True)
     r=json.loads(p.stdout)
     assert r['validated']==n and r['mode']==mode and r['panel']==panel and r['counting']==(kind=='alloc') and r['validation_failures']==0
     expected=(n+4 if panel.startswith('fleet-') else (n*2+2 if panel in ('connect-cold','rediscover') else (n+2 if panel in ('request-get','connect-hit') else 0)))
     assert r['expected_replies']==expected
     if kind=='alloc':
      for key in ('ns_sum','wall_ns','p50_ns','p95_ns','p99_ns'): r.pop(key)
     else:
      assert r.pop('allocated_calls')==r.pop('requested_bytes')==0
      assert r['p99_ns'] is not None
      r['ops_per_measured_second']=n*1e9/(r['wall_ns'] or r['ns_sum'])
     r.update(pair=i+1,order=order,arm=arm,process_maxrss_kib=int(rss.read_text()))
     raw.append(r);print('D2_RAW '+json.dumps(r),flush=True);print(json.dumps(r),file=f,flush=True)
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
   print('D2_SUM '+json.dumps(dict(panel=panel,mode=mode,width=width,metric=key,base=statistics.median(av),candidate=statistics.median(bv),ratios=ratios)),flush=True)
