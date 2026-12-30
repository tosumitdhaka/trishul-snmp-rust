"""Predeclared isolated D3 study. No exploratory reruns. Output includes all arms."""
from pathlib import Path
from collections import defaultdict
import gzip, hashlib, json, math, os, shutil, statistics as st, subprocess, sys
bins,out=map(Path,sys.argv[1:3]);cpu=sys.argv[3]
rows=[];panels=[]
def add(panel,mode,width,blocks,n,warm,dup=False):
    panels.append((panel,mode,width,blocks,n,warm,dup))
for mode in ('none','auth'):add('wrap',mode,16,32,120000,4096,True)
for mode in ('auth','aes','aes-same'):
    for width in (1,16):
        primary=mode=='auth' and width==16
        add('ku-hit',mode,width,12 if primary else 6,32768 if primary else 8192,2048 if primary else 256,primary)
        add('ku-miss',mode,width,6,4096,256)
    for net in ('new-both','new-ku','new-engine','new-empty'):
        # A cold engine needs discovery; a cold shared Ku performs an actual derivation.
        slow=net!='new-both'
        add(net,mode,1,6,4096 if slow else 8192,256)
spec={'arms':['baseline','D3 only'],'columns':['panel','mode','width','blocks','timed count','warmups','duplicate controls'],
      'panels':panels,'criteria':{'rate_min':.95,'p95_max':1.05,'p99_max':1.10,'rss_max':1.10},
      'interval_ranks_1_based':{'6':[1,6],'12':[3,10],'32':[10,23]},
      'counter':'Rust process allocator requested calls and bytes; counts scoped to measured operations. Alloc/read uses separate calibrated binary; 128 cheap or 64 expensive samples per arm/block, not a tail estimate.',
      'rss':'independent plain processes without duration vector; same panel/iterations and prewarm as timing; process high-water RSS, not live heap',
      'timing':'service rate = ops/sum of individual measured call time; wall_ns includes untimed setup + reply validation and is not the service-rate denominator',
      'same_arm':'all duplicates retained; arms reduced to geometric mean before matching on block',
      'network':'validated successful responder replies + correct value/OID only, no kernel drop metric'}
(out/'protocol.json').write_text(json.dumps(spec,indent=2))
def run(kind,panel,mode,width,block,slot,arm,n,warm):
    tag=f'{panel}-{mode}-{width}-{block:02d}-{slot}{arm}-{kind}'
    path=out/'traces'/(tag+'.bin')
    env=os.environ.copy()
    if kind=='time':env['D3_TRACE_PATH']=str(path)
    program=bins/(arm+('-alloc' if kind=='alloc' else '-plain'))
    cmd=['taskset','-c',cpu,str(program),panel,mode,str(width),str(n),str(warm),kind]
    rss=out/'rss.tmp'
    if kind=='rss':cmd=['/usr/bin/time','-f','%M','-o',str(rss)]+cmd
    p=subprocess.run(cmd,capture_output=True,text=True,env=env)
    if p.returncode:
        # Never dump frames or credential data. Nonzero exit invalidates this arm/run.
        print(f'FAILED {tag} exit={p.returncode}',flush=True);raise SystemExit(p.returncode or 1)
    r=json.loads(p.stdout);assert r['kind']==kind and r['ops']==r['validated']==n and r['failure_count']==0
    assert (r['panel'],r['mode'],r['width'],r['warm'])==(panel,mode,width,warm)
    expected=2+n*(1 if panel in ('new-both','new-engine') else 2) if panel.startswith('new-') else 0
    assert r['checked_replies']==expected
    r.update(block=block,slot=slot,arm=arm)
    if kind=='time':
        assert r['calls']==r['requested_bytes']==0 and r['ns_sum']>0
        assert path.stat().st_size==8*n
        r['rate']=n*1e9/r['ns_sum'];r['trace']=path.name+'.gz'
        # Plain duration ns only, original order, unsigned little-endian u64. No wire or key material.
        with path.open('rb') as f,gzip.open(str(path)+'.gz','wb',compresslevel=1) as g:shutil.copyfileobj(f,g)
        path.unlink()
    if kind=='rss':
        assert r['p99_ns'] is None
        r['rss_kib']=int(rss.read_text());assert r['rss_kib']>0
    if kind=='alloc':
        assert r['p99_ns'] is None
        r['calls_per_op']=r['calls']/n;r['bytes_per_op']=r['requested_bytes']/n
    rows.append(r);raw.write(json.dumps(r,separators=(',',':'))+'\n'); raw.flush()
def analyze():
    group=defaultdict(list)
    for r in rows:group[(r['panel'],r['mode'],r['width'],r['kind'])].append(r)
    result=[];all_pass=True
    for (panel,mode,width,kind),data in group.items():
        for metric,limit,minimum in ({'time':[('rate',.95,True),('p95_ns',1.05,False),('p99_ns',1.10,False),('p50_ns',None,False)],'rss':[('rss_kib',1.10,False)],'alloc':[('calls_per_op',None,False),('bytes_per_op',None,False)]}[kind]):
            per=defaultdict(lambda:defaultdict(list))
            for r in data:per[r['block']][r['arm']].append(r[metric])
            if len(per) not in (6,12,32):continue
            ratios=[];aa=[];bb=[];a_vals=[];b_vals=[]
            for block,d in sorted(per.items()):
                assert len(d['A'])==len(d['B']) and len(d['A']) in (1,2)
                a,b=map(lambda v:st.geometric_mean(v) if min(v)>0 else st.mean(v),(d['A'],d['B']))
                a_vals.append(a);b_vals.append(b)
                if a>0:ratios.append(b/a)
                if len(d['A'])==2:
                    aa.append(d['A'][1]/d['A'][0]);bb.append(d['B'][1]/d['B'][0])
            if not ratios:continue
            s=sorted(ratios);i,j={6:(1,6),12:(3,10),32:(10,23)}[len(s)]
            lo,hi=s[i-1],s[j-1]
            if limit is None:verdict='context'
            elif minimum:verdict='pass' if lo>=limit else ('adverse' if hi<limit else 'uncertain')
            else:verdict='pass' if hi<=limit else ('adverse' if lo>limit else 'uncertain')
            if verdict in ('adverse','uncertain'):all_pass=False
            result.append(dict(panel=panel,mode=mode,width=width,kind=kind,metric=metric,
                anchor_median=st.median(a_vals),candidate_median=st.median(b_vals),median=st.median(ratios),
                lo=lo,hi=hi,ratios=ratios,A_duplicate=aa,B_duplicate=bb,limit=limit,verdict=verdict,
                excursions=sum((x<limit if minimum else x>limit) for x in ratios) if limit else None))
    (out/'summary.json').write_text(json.dumps(result,indent=2))
    return all_pass
with (out/'raw.jsonl').open('w',1) as raw:
    # Complete allocation/correctness coverage first, then time and independent RSS.
    for kind in ('alloc','time','rss'):
        for block in range(32 if kind!='alloc' else 6):
            for p in (panels if block%2==0 else list(reversed(panels))):
                panel,mode,width,m,n,warm,dup=p
                if block>=m:continue
                if kind=='alloc':n=64 if (panel=='ku-miss' or panel.startswith('new-')) else 128;warm=16;dup=False
                order=(('ABBA' if block%2==0 else 'BAAB') if dup else ('AB' if block%2==0 else 'BA'))
                for slot,arm in enumerate(order):run(kind,panel,mode,width,block,slot,arm,n,warm)
            print(f'completed {kind} block {block+1}, raw rows={len(rows)}',flush=True)
        analyze()
checks=[]
for panel,mode,width,m,n,warm,dup in panels:
    if panel.startswith('new-'):continue
    d=[r for r in rows if (r['panel'],r['mode'],r['width'],r['kind'])==(panel,mode,width,'alloc')]
    per=defaultdict(dict)
    for r in d:per[r['block']][r['arm']]=r
    # A newly empty AES same-phrase session inserts on auth then hits the same entry on privacy.
    saved=0 if panel=='wrap' else ((1 if mode=='aes-same' else 0) if panel=='ku-miss' else (1 if mode=='auth' else 2))
    deltas=[v['A']['calls_per_op']-v['B']['calls_per_op'] for v in per.values()]
    checks.append({'panel':panel,'mode':mode,'width':width,'expected_saved':saved,'deltas':deltas,
                   'ok':len(deltas)==6 and all(abs(x-saved)<1e-12 for x in deltas)})
(out/'alloc-checks.json').write_text(json.dumps(checks,indent=2))
decision='GO' if analyze() and all(x['ok'] for x in checks) else 'HOLD'
(out/'complete.json').write_text(json.dumps({'rows':len(rows),'panels':len(panels),'validated_observations':sum(r['validated'] for r in rows),'decision':decision}))
print('DATA COMPLETE',decision,'panels',len(panels),'rows',len(rows),flush=True)
