"""Summarize actual independent pairs; raw.jsonl contains each process."""
import csv
import json
import statistics
import sys
from pathlib import Path

out = Path(sys.argv[1])
rows = [json.loads(l) for l in (out / 'raw.jsonl').read_text().splitlines()]
indexed = {}
for r in rows:
    key = (r['case'], r['size'], r['mode'], r['pair'], r['arm'])
    assert key not in indexed, key
    assert r['ops'] == r['validated'] and r['ops'] > 0 and not r['errors'] and not r['timeouts'], r
    indexed[key] = r
specs = [(case, n) for case in ('warm-single', 'warm-batch', 'cold-batch') for n in (1,16,64,256)]
specs += [(case, n) for case in ('dup-warm','dup-cold') for n in (16,32)]
assert len(rows) == 6 * 2 * 2 * len(specs), len(rows)
def measure(r):
    if r['mode'] == 'time':
        return dict(targets_per_second=r['ops']*1e9/r['elapsed_ns'], call_p50_us=r['p50_ns']/1e3,
                    call_p95_us=r['p95_ns']/1e3,call_p99_us=r['p99_ns']/1e3,client_peak_kib=r['rss_kib'])
    return dict(allocator_calls_per_target=r['alloc_calls']/r['ops'],allocated_bytes_per_target=r['alloc_bytes']/r['ops'],
                realloc_calls_per_target=r['realloc_calls']/r['ops'],realloc_new_bytes_per_target=r['realloc_bytes']/r['ops'])
def md(v): return statistics.median(v)
with (out/'paired.csv').open('w',newline='') as f:
    cw=csv.writer(f); cw.writerow(['case','size','mode','metric','base_median','candidate_median','paired_diff_median','paired_diff_min','paired_diff_max','paired_ratio_median','paired_ratio_min','paired_ratio_max'])
    for case,n in specs:
        for mode in ('time','alloc'):
            x=[];y=[]
            for p in range(1,7):
                a=indexed[case,n,mode,p,'base'];b=indexed[case,n,mode,p,'candidate']
                assert (a['ops'],a['calls'],a['validated']) == (b['ops'],b['calls'],b['validated']), (a,b)
                x.append(measure(a)); y.append(measure(b))
            for k in x[0]:
                xs=[v[k] for v in x]; ys=[v[k] for v in y]
                ds=[b-a for a,b in zip(xs,ys)];rs=[b/a for a,b in zip(xs,ys) if a>0]
                assert len(ds)==6
                vals=[md(xs),md(ys),md(ds),min(ds),max(ds)] + ([md(rs),min(rs),max(rs)] if len(rs)==6 else ['','',''])
                cw.writerow([case,n,mode,k,*vals])
                if (k in ('allocator_calls_per_target','allocated_bytes_per_target','targets_per_second','call_p95_us','client_peak_kib')):
                    print(f'{case:12} {n:3} {k:27} {md(xs):.3f} -> {md(ys):.3f} diff {md(ds):+.3f} [{min(ds):+.3f},{max(ds):+.3f}]')
print('All 384 fresh client process observations present; per-cell summaries descriptive, not independent target tails unless warm-single.')
