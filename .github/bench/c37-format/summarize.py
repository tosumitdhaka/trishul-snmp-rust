"""All medians below summarize six matched process pairs, not pooled latency samples."""
import hashlib
import json
import pathlib
import statistics as stats
import sys

root = pathlib.Path(sys.argv[1])
rows = [json.loads(x) for x in (root / "raw.jsonl").read_text().splitlines()]
assert len(rows) == 6 * 2 * 3 * 4 * 2
print("six alternating fresh-process pairs; whole-batch latency (ns), sustained rows/s, process peak RSS (KiB)")
print("allocator: Rust alloc/zeroed + realloc calls and requested sizes only, not Python allocations or retained bytes.")
for panel in ["text", "mixed", "no-text"]:
    for size in [1, 25, 100, 1000]:
        subset = [r for r in rows if (r["panel"], r["n"]) == (panel, size)]
        assert len({(r["wire_sha256"], r["result_sha256"], r["packet_bytes"]) for r in subset}) == 1
        assert len({tuple(r["affinity"]) for r in subset}) == 1
        print(f"\n{panel}/{size}: {subset[0]['packet_bytes']} wire bytes; wire={subset[0]['wire_sha256']}; typed result={subset[0]['result_sha256']}")
        for mode in ["time", "alloc"]:
            records = {(r["pair"], r["arm"]): r for r in subset if r["mode"] == mode}
            assert len(records) == 12
            metrics = ["rows_s", "p50_ns", "p95_ns", "p99_ns", "peak_rss_kib"] if mode == "time" else ["alloc_calls", "alloc_bytes", "realloc_calls", "realloc_bytes"]
            for metric in metrics:
                def val(p, arm):
                    r = records[p, arm]
                    if mode == "time":
                        assert r["reps"] == len(r["decode_ns"]) >= 256
                        return r[metric]
                    assert len(r["raw_counts"]) == 32
                    return r["counts_per_batch"][metric]
                before = [val(p, "base") for p in range(1, 7)]
                after = [val(p, "candidate") for p in range(1, 7)]
                pct = [(b/a - 1)*100 for a,b in zip(before,after) if a]
                print(f"  {metric}: {stats.median(before):.3f} -> {stats.median(after):.3f}; paired % "
                      + (f"median={stats.median(pct):+.2f}, range=[{min(pct):+.2f},{max(pct):+.2f}], deltas={[round(x,2) for x in pct]}" if pct else "n/a: baseline=0"))
print("\nraw.jsonl sha256:", hashlib.sha256((root / "raw.jsonl").read_bytes()).hexdigest())
