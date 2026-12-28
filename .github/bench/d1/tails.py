"""Follow-up for noisy cold/cache-hit/warm p99, without changing the frozen arms or original rows.
Twelve predeclared four-process blocks per panel; alternating ABBA and BAAB cancels first-order drift.
Each process validates 30,000 real operations; compare per-process quantiles, never quantiles of means.
"""
from pathlib import Path
import json, math, statistics, subprocess, sys
bins,out=map(Path,sys.argv[1:3])
cpu=sys.argv[3]
panels=['connect-hit','connect-cold','request-get']
n=30000
rows=[]
with (out/'supplement.jsonl').open('w') as log:
    for block in range(12):
        order='ABBA' if block%2==0 else 'BAAB'
        for panel in panels[block%3:]+panels[:block%3]:
            for slot,arm in enumerate(order,1):
                rss=out/'last-rss.txt'
                p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,
                    str(bins/(arm+'-plain')),panel,'auth','1',str(n)],check=True,capture_output=True,text=True)
                r=json.loads(p.stdout)
                assert r['validated']==n and not r['counting'] and r['validation_failures']==0
                assert r['expected_replies']==2+n*(2 if panel=='connect-cold' else 1)
                assert r.pop('allocated_calls')==r.pop('requested_bytes')==0 and r['p99_ns'] is not None
                r.update(block=block+1,order=order,slot=slot,arm=arm,process_maxrss_kib=int(rss.read_text()),
                         ops_per_measured_second=n*1e9/r['ns_sum'])
                rows.append(r)
                print('D1_TAIL '+json.dumps(r),flush=True); print(json.dumps(r),file=log,flush=True)
assert len(rows)==144
for panel in panels:
    for k in ['ops_per_measured_second','p50_ns','p95_ns','p99_ns','process_maxrss_kib']:
        ratios=[]; control={'A':[],'B':[]}
        for block in range(1,13):
            groups={arm:[r[k] for r in rows if r['panel']==panel and r['block']==block and r['arm']==arm] for arm in 'AB'}
            assert all(len(v)==2 for v in groups.values())
            ratios.append(statistics.geometric_mean(groups['B'])/statistics.geometric_mean(groups['A']))
            for arm in 'AB': control[arm].append(groups[arm][1]/groups[arm][0])
        print(f'TAIL_RATIO {panel} {k} median={statistics.median(ratios):.5f} blocks={ratios} same_arm={control}')
