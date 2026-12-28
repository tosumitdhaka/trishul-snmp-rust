"""Paired individual-operation timing, allocation and fresh-process high-water RSS; sum excludes validation."""
from pathlib import Path
import json, statistics, subprocess, sys
bins, out = map(Path, sys.argv[1:3])
cpu = sys.argv[3]
panels = ['connect-cold','connect-no-cache','rediscover','connect-hit','request-get']
raw=[]
with (out/'raw.jsonl').open('w') as f:
    for i in range(6):
        order = 'AB' if i%2==0 else 'BA'
        for panel in panels[i%len(panels):]+panels[:i%len(panels)]:
            for kind in ('plain','alloc'):
                n = 10000 if kind=='plain' else 512
                for arm in order:
                    rss=out/'last-rss.txt'
                    p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,
                        str(bins/(arm+'-'+kind)),panel,'auth','1',str(n)],check=True,capture_output=True,text=True)
                    r=json.loads(p.stdout)
                    assert r['validated']==n and r['counting']==(kind=='alloc') and r['validation_failures']==0
                    assert r['expected_replies']==2+n*(1 if panel in ('connect-hit','request-get') else 2)
                    if kind=='alloc':
                        assert r['allocated_calls']>0 and r['requested_bytes']>0
                        for key in ('ns_sum','p50_ns','p95_ns','p99_ns'): del r[key]
                    else:
                        assert r.pop('allocated_calls')==r.pop('requested_bytes')==0
                        assert r['p99_ns'] is not None
                        r['ops_per_measured_second']=n*1e9/r['ns_sum']
                    r.update(pair=i+1,order=order,arm=arm,process_maxrss_kib=int(rss.read_text()))
                    raw.append(r)
                    print('D1_RAW '+json.dumps(r),flush=True); print(json.dumps(r),file=f,flush=True)
assert len(raw)==120
for panel in panels:
    for kind,keys in ((False,['ops_per_measured_second','p50_ns','p95_ns','p99_ns','process_maxrss_kib']),
                      (True,['allocated_calls','requested_bytes'])):
        for key in keys:
            ratios=[]
            for pair in range(1,7):
                ab={r['arm']:r for r in raw if r['pair']==pair and r['panel']==panel and r['counting']==kind}
                ratios.append(ab['B'][key]/ab['A'][key])
            print(f'RATIO {panel} {key} candidate/base median={statistics.median(ratios):.5f} pairs={ratios}')
