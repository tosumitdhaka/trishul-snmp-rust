"""One predeclared D1-only experiment. No external target or timing on credentials."""
import json,math,pathlib,statistics as st,subprocess,sys
bins,out=map(pathlib.Path,sys.argv[1:3]);cpu=sys.argv[3]
panels=[(p,'auth',1) for p in ('connect-cold','connect-no-cache','rediscover','connect-hit','request-get')]+[('wrap',m,16) for m in ('none','auth')]
def emit(tag,o,file=None):
 line=json.dumps(o,sort_keys=True,separators=(',',':'),allow_nan=False)
 print(tag+' '+line,flush=True)
 if file: print(line,file=file,flush=True)
def run(i,order,slot,arm,idx,count):
 panel,mode,width=panels[idx];wr=panel=='wrap'
 warm=0 if count else (2048 if wr else 512)
 n=1024 if count else (120000 if wr else 20000)
 kind='alloc' if count else 'plain'
 rss=out/'process-rss.txt'
 p=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),'taskset','-c',cpu,str(bins/f'{arm}-{kind}'),panel,mode,str(width),str(n)],capture_output=True,text=True)
 if p.returncode: raise RuntimeError(f'{panel}/{mode}/{arm}: '+p.stderr[-600:])
 r=json.loads(p.stdout)
 assert (r['panel'],r['mode'],r['varbinds'],r['counting'],r['validated'])==(panel,mode,width,count,n)
 replies=0 if wr else (2+(n+warm)*(1 if panel in ('connect-hit','request-get') else 2))
 assert r['expected_replies']==replies and r['validation_failures']==0
 row=dict(block=i+1,order=order,slot=slot,arm=arm,kind=kind,panel=panel,mode=mode,width=width,n=n,untimed_warmup=warm,replies=replies)
 if count:
  row.update(calls_per_op=r['allocated_calls']/n,bytes_per_op=r['requested_bytes']/n)
 else:
  assert r['allocated_calls']==r['requested_bytes']==0 and r['wall_ns']>0 and 0<r['p50_ns']<=r['p95_ns']<=r['p99_ns']
  row.update(wall_rate=n*1e9/r['wall_ns'],timed_region_rate=n*1e9/r['ns_sum'],p50=r['p50_ns'],p95=r['p95_ns'],p99=r['p99_ns'],rss_kib=int(rss.read_text()))
 return row
raw={}
with (out/'rows.jsonl').open('w') as f:
 for i in range(32):
  eligible=[idx for idx in range(7) if i<12 or idx>=5]
  offset=i%len(eligible)
  for idx in eligible[offset:]+eligible[:offset]:
   order=('ABBA','BAAB')[(i+idx)%2]
   for slot,arm in enumerate(order,1):
    r=run(i,order,slot,arm,idx,False);raw.setdefault((i,idx,arm,False),[]).append(r);emit('D1_RAW',r,f)
 for i in range(6):
  for j in range(7):
   idx=(j+i)%7
   order=('AB','BA')[(i+idx)%2]
   for slot,arm in enumerate(order,1):
    r=run(i,order,slot,arm,idx,True);raw.setdefault((i,idx,arm,True),[]).append(r);emit('D1_ALLOC',r,f)
assert sum(len(v) for v in raw.values())==12*5*4+32*2*4+6*7*2
gates=[]
with (out/'summary.jsonl').open('w') as f:
 for idx,(panel,mode,width) in enumerate(panels):
  n=12 if idx<5 else 32;lo,hi=(2,9) if n==12 else (9,22)
  for metric,limit in [('wall_rate',.95),('p95',1.05),('p99',1.10),('rss_kib',1.10),('p50',None),('timed_region_rate',None)]:
   rs=[];duplicate=[];av=[];bv=[]
   for i in range(n):
    a,b=[[v[metric] for v in raw[i,idx,k,False]] for k in 'AB'];assert len(a)==len(b)==2
    av.append(st.geometric_mean(a));bv.append(st.geometric_mean(b));rs.append(bv[-1]/av[-1]);duplicate.append([a[1]/a[0],b[1]/b[0]])
   low,center,high=sorted(rs)[lo],st.median(rs),sorted(rs)[hi]
   upward=metric!='wall_rate'
   bad=None if limit is None else [i+1 for i,x in enumerate(rs) if (x>limit if upward else x<limit)]
   gate='descriptive' if limit is None else (('harm' if low>limit else ('safe' if high<=limit else 'unresolved')) if upward else ('harm' if high<limit else ('safe' if low>=limit else 'unresolved')))
   if limit is not None: gates.append(gate)
   emit('D1_SUM',dict(panel=panel,mode=mode,width=width,metric=metric,baseline=st.median(av),candidate=st.median(bv),lo=low,median=center,hi=high,limit=limit,excursions=bad,gate=gate,ratios=rs,duplicates=duplicate),f)
  for metric in ('calls_per_op','bytes_per_op'):
   a,b=[[raw[i,idx,k,True][0][metric] for i in range(6)] for k in 'AB']
   changes=[y-x for x,y in zip(a,b)]
   if idx<3: good=all(x<=(-1 if metric=='calls_per_op' else 0) for x in changes)
   elif metric=='calls_per_op': good=all(abs(x)<=.02 for x in changes)
   else: good=None
   if good is not None:gates.append('safe' if good else 'unresolved')
   emit('D1_ALLOC_SUM',dict(panel=panel,mode=mode,width=width,metric=metric,baseline=a,candidate=b,deltas=changes,gate='descriptive' if good is None else ('safe' if good else 'unresolved')),f)
 result=dict(rows=sum(map(len,raw.values())),timed=sum(v['n'] for vs in raw.values() for v in vs if v['kind']=='plain'),counted=sum(v['n'] for vs in raw.values() for v in vs if v['kind']=='alloc'),validated_warmups=sum(v['untimed_warmup'] for vs in raw.values() for v in vs),gates={s:gates.count(s) for s in set(gates)},disposition='REGRESSION' if 'harm' in gates else ('HOLD' if 'unresolved' in gates else 'PASS'))
 emit('D1_DISPOSITION',result,f)
