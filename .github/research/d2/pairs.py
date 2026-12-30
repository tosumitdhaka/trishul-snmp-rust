"""Frozen Dec 30 standalone D2 tests. Unit of inference: a four-process block."""
from pathlib import Path
import collections, json, random, statistics, subprocess, sys
bins, out = map(Path, sys.argv[1:3])
cpu = sys.argv[3]
primary=[('wrap','auth',16),('wrap','none',16)]
secondary=[('wrap',m,w) for m in ('none','auth','aes','des3') for w in (1,16)]
secondary += [(p,'auth',1) for p in ('wrap-id32','wrap-id33','wrap-id96','adopt','request-get','connect-cold','connect-hit','rediscover')]
secondary += [(p,m,16) for p in ('fleet-same','fleet-distinct') for m in ('auth','aes')]
raw=[]
def execute(phase,i,order,pos,spec,kind,n,warm,f):
    panel,mode,width=spec; arm=order[pos]
    rss=out/'last-rss.txt'
    p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,str(bins/(arm+'-'+kind)),panel,mode,str(width),str(n),str(warm)],check=True,capture_output=True,text=True)
    r=json.loads(p.stdout)
    assert (r['panel'],r['mode'],r['varbinds'],r['validated'],r['warmup'],r['counting'],r['validation_failures'])==(*spec,n,warm,kind=='alloc',0)
    reps=(n+4 if panel.startswith('fleet-') else n*2+2 if panel in ('connect-cold','rediscover') else n+2 if panel in ('request-get','connect-hit') else 0)
    assert r['expected_replies']==reps
    if kind=='alloc':
        for key in ('ns_sum','wall_ns','p50_ns','p95_ns','p99_ns'): r.pop(key)
    else:
        assert r.pop('allocated_calls') == r.pop('requested_bytes') == 0
        assert r['p99_ns'] is not None
        r['rate']=n*1e9/(r['wall_ns'] or r['ns_sum'])
    r.update(phase=phase,block=i+1,order=order,arm=arm,position=pos,process_maxrss_kib=int(rss.read_text()))
    print(json.dumps(r),file=f,flush=True); raw.append(r)
rng=random.Random(431230)
with (out/'raw.jsonl').open('w') as f:
 for phase,grid,N in [('primary',primary,32),('secondary',secondary,6)]:
    orders={w:['ABBA','BAAB']*(N//2) for w in grid}
    for vals in orders.values(): rng.shuffle(vals)
    for i in range(N):
        sequence=grid[i%len(grid):]+grid[:i%len(grid)]
        for w in sequence:
            kinds=('plain',) if phase=='primary' else ('plain','alloc')
            for kind in kinds:
                n=(120000 if phase=='primary' else 30000) if kind=='plain' else 512
                warm=4096 if phase=='primary' else 0
                for pos in range(4):
                    execute(phase,i,orders[w][i],pos,w,kind,n,warm,f)
        print(phase,'finished balanced block',i+1,'of',N,flush=True)
expected=32*2*4+6*len(secondary)*8
assert len(raw)==expected
med=statistics.median
counts=collections.Counter()
def classify(key,values,idx):
    lo,hi=sorted(values)[idx[0]],sorted(values)[idx[1]]
    if key=='rate': verdict='PASS' if lo>=.95 else 'ADVERSE' if hi<.95 else 'UNRESOLVED'
    else:
        lim={'p95_ns':1.05,'p99_ns':1.10,'process_maxrss_kib':1.10}.get(key)
        verdict='DESCRIPTIVE' if not lim else 'PASS' if hi<=lim else 'ADVERSE' if lo>lim else 'UNRESOLVED'
    return lo,hi,verdict
with (out/'summary.jsonl').open('w') as sf:
 for phase,grid,N in [('primary',primary,32),('secondary',secondary,6)]:
    for spec in grid:
        for kind in (('plain',) if phase=='primary' else ('plain','alloc')):
            counting=(kind=='alloc')
            for key in (('allocated_calls','requested_bytes') if counting else ('rate','p50_ns','p95_ns','p99_ns','process_maxrss_kib')):
                av=[]; bv=[]; ratios=[]; same=[]
                for i in range(1,N+1):
                    vals={}
                    for arm in 'AB':
                        vals[arm]=[r[key]/(r['validated'] if counting else 1) for r in raw if (r['phase'],r['block'],r['panel'],r['mode'],r['varbinds'],r['counting'],r['arm'])==(phase,i,*spec,counting,arm)]
                        assert len(vals[arm])==2
                    a,b=map(med,(vals['A'],vals['B']))
                    av.append(a);bv.append(b)
                    ratios.append(b/a if a else None)
                    same.append([max(x)/min(x) if min(x) else None for x in (vals['A'],vals['B'])])
                rec={'phase':phase,'spec':spec,'key':key,'A_median':med(av),'B_median':med(bv),'A_blocks':av,'B_blocks':bv,'paired_ratios':ratios,'same_arm_spreads':same}
                if counting:
                    rec['per_operation_deltas']=[y-x for x,y in zip(av,bv)]
                    if spec[0] in ('wrap','wrap-id32','wrap-id33','wrap-id96','adopt','connect-hit'):
                        length=32 if spec[0]=='wrap-id32' else 8 if spec[0]=='wrap' else 0
                        wanted=(-1 if length else 0) if key=='allocated_calls' else -length
                        rec['mechanism_gate']='PASS' if all(d==wanted for d in rec['per_operation_deltas']) else 'UNRESOLVED'
                        counts['allocation:'+rec['mechanism_gate']]+=1
                else:
                    lo,hi,v=classify(key,ratios,(9,22) if phase=='primary' else (0,5))
                    rec.update(low=lo,high=hi,verdict=v)
                    counts[phase+':'+v]+=1
                print(json.dumps(rec),file=sf,flush=True)
                print('D2_SUM',json.dumps({k:v for k,v in rec.items() if k not in ('A_blocks','B_blocks','paired_ratios','same_arm_spreads')}),flush=True)
print('D2_DISPOSITION',dict(counts),'Non-pass prespecified gates are retained, not rerun.')
