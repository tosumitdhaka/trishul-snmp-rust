"""One predeclared time-only confirmation. Release driver is unchanged; only N differs."""
import csv
import json
import math
import statistics
import sys
from pathlib import Path

CASES = (("cold-batch", 64), ("dup-cold", 32), ("warm-batch", 64))
PAIRS, CALLS = 12, 512
METRICS = ("batch_p50_us", "batch_p95_us", "batch_p99_us", "targets_per_s", "client_peak_KiB")


def summarize(out):
    rows = [json.loads(line) for line in (out / "raw.jsonl").read_text().splitlines()]
    obs = {}
    assert len(rows) == PAIRS * 2 * len(CASES)
    for r in rows:
        k = (r["case"], r["size"], r["pair"], r["arm"])
        assert k not in obs and (k[0], k[1]) in CASES and 1 <= k[2] <= PAIRS
        assert k[3] in ("base", "candidate") and r["mode"] == "time" and r["ok"]
        assert r["order"] == ("base candidate" if k[2] % 2 else "candidate base")
        assert r["errors"] == r["timeouts"] == r["wire_invalid"] == 0
        assert r["transport_reported_drops"] is None  # uninstrumented; not measurable here
        assert r["ops"] == r["validated"] == r["attempted"] == r["wire_rx"] == r["wire_tx"] == CALLS * k[1]
        assert r["calls"] == r["calls_attempted"] == len(r["samples_ns"]) == CALLS
        a = sorted(r["samples_ns"])
        assert min(a) > 0 and sum(a) == r["elapsed_ns"]
        vals = []
        for q in (50, 95, 99):
            v = a[math.ceil(CALLS*q/100) - 1]
            assert v == r[f"p{q}_ns"]
            vals.append(v/1000)
        obs[k] = (*vals, r["ops"]*1e9/r["elapsed_ns"], r["rss_kib"])
    print("Wire/application reconciliation (counter excludes each setup call):")
    for arm in ("base", "candidate"):
        x = [r for r in rows if r["arm"] == arm]
        print(arm, {k: sum(r[k] for r in x) for k in ("calls", "attempted", "validated", "wire_rx", "wire_tx", "wire_invalid", "errors", "timeouts")})
    print("No inferred internal queue-drop counts: public time builds had no drop/cap instrumentation.")
    print("Reported tails are whole public batch calls; RSS is client-process lifetime peak, KiB.")
    print("Comparisons are descriptive paired fresh-process data on one runner; no outlier rejection.")
    print("Primary: cold64 p95. Prespecified material boundary +5%; no claim of equivalence.")
    with (out / "pairs.csv").open("w", newline="") as pf, (out / "summary.csv").open("w", newline="") as sf:
        pw, sw = csv.writer(pf), csv.writer(sf)
        pw.writerow(["case","size","metric","pair","execution_order","base","candidate","ratio","diff"])
        sw.writerow(["case","size","metric","base_median","candidate_median","paired_ratio_median","paired_ratio_min","paired_ratio_third_lowest","paired_ratio_third_highest","paired_ratio_max","paired_ratio_gt_1","paired_ratio_gt_1.05","paired_ratio_by_pair"])
        for case, n in CASES:
            for m, name in enumerate(METRICS):
                ratios, xs, ys = [], [], []
                for pair in range(1, PAIRS+1):
                    x = obs[case,n,pair,"base"][m]; y = obs[case,n,pair,"candidate"][m]
                    assert x > 0 and y > 0
                    xs.append(x); ys.append(y); ratios.append(y/x)
                    pw.writerow([case,n,name,pair,("AB" if pair%2 else "BA"),x,y,y/x,y-x])
                s = sorted(ratios)
                ratio_list = " ".join(f"{v:.5f}" for v in ratios)
                sw.writerow([case,n,name,statistics.median(xs),statistics.median(ys),statistics.median(s),s[0],s[2],s[-3],s[-1],sum(v>1 for v in s),sum(v>1.05 for v in s),ratio_list])
                print(f"{case}{n} {name}: {statistics.median(xs):.2f} -> {statistics.median(ys):.2f}; paired ratio median {statistics.median(s):.4f}, range [{s[0]:.4f}, {s[-1]:.4f}], central 8 [{s[2]:.4f}, {s[-3]:.4f}], per pair: {ratio_list}")
    print("Original separate matched run 52208121063 retained, not pooled with this confirmation.")


if __name__ == "__main__":
    if sys.argv[1] == "summary":
        summarize(Path(sys.argv[2]))
    else:
        import driver

        def supplemental_reps(case, n, alloc):
            assert not alloc and (case, n) in CASES
            return CALLS

        driver.reps_for = supplemental_reps
        sys.exit(driver.main())
