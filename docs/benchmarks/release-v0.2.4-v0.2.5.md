# v0.2.4 vs the conservative v0.2.5 candidate

This compares the [published v0.2.4 source](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/d2575091c4f7c177a517e21a93382eb16eb275a8) with the [unreleased v0.2.5 candidate](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/f9951914d39587fa48edd74e23dd62051d93325b) directly. It does **not** multiply the gains from earlier PRs. The candidate includes stages A–C and the D0 benchmark repair; none of the D1–D4 experimental runtime changes is present. The repaired USM harness is not used to time an old, non-equivalent baseline.

**The largest repeatable change here is long MIB lookup.** On the 5,000-object fixture the 128-arc prefix hit was 16.5% faster by paired throughput (122 → 7 allocations), and the long miss was 40.8% faster (117 → 2). Four sessions sharing one UDP peer made about three fewer allocations per completed GET, but fleet throughput moved little. Python used fewer Rust allocations for warm polling and for rows containing formatted text; that did not translate into a comparable percentage improvement in wall time.

**Latency-sensitive consumers should read the tails.** No panel's six-pair median crossed the declared warning thresholds, but a 64-target Python poll had 0.970 → 2.596 ms batch p99 in one pair. No-text Python decode had two pairs above 2× baseline p99. The experiment did not establish latency equivalence, a universal speedup, or a regression-free release.

## Primary results: each revision built with its own lock

(A → B) denotes the median of six processes per version. **Paired rate change** is the median of the six B/A rate ratios, not the ratio of the two displayed medians. Wall rates include output validation. For Python polling and formatting, allocations and requested bytes are **per public call/batch**, not per target/row. They count Rust allocator requests in the extension, not Python heap objects. Native network counts include the in-process responder, manager and runtime.

| Workload | Rate unit | Wall rate: A → B | Paired rate change | Allocations/call: A → B | Requested bytes/call: A → B |
| --- | --- | ---: | ---: | ---: | ---: |
| MIB: exact hit | lookups/s | 3,194,356 → 3,240,621 | +1.2% | 5 → 5 | 48 → 48 |
| MIB: 128-arc prefix hit | lookups/s | 119,221 → 138,729 | +16.5% | 122 → 7 | 33,236 → 1,036 |
| MIB: 128-arc miss | lookups/s | 253,748 → 358,369 | +40.8% | 117 → 2 | 32,626 → 426 |
| UDP: one peer, sequential | GETs/s | 26,040 → 25,722 | −0.2% | 14 → 14 | 3,026 → 3,026 |
| UDP: four sessions, one peer | GETs/s | 77,083 → 78,271 | +1.7% | 24.03 → 21.03 | 43,016 → 39,266 |
| UDP: 16 distinct peers | GETs/s | 98,252 → 97,992 | −0.2% | 15.05 → 15.05 | 13,785 → 13,785 |
| Python: successful 3-OID `get_many` | varbinds/s | 71,416 → 73,120 | −0.04% | 15 → 15 | 1,543 → 1,543 |
| Python: warm poll, one target | targets/s | 20,222 → 20,190 | +0.03% | 20 → 18 | 3,302 → 3,278 |
| Python: warm poll, 64 targets | targets/s | 85,233 → 84,926 | −0.4% | 839 → 711 | 175,040 → 173,504 |
| Python decode: text, 1,000 rows | rows/s | 2,992,087 → 3,030,409 | +1% | 1,763 → 763 | 275,176 → 259,164 |
| Python decode: mixed, 1,000 rows | rows/s | 3,773,803 → 3,845,063 | +2% | 732 → 414 | 194,157 → 189,069 |
| Python decode: no text, 1,000 rows | rows/s | 4,349,122 → 4,368,637 | +0.04% | 250 → 250 | 156,495 → 156,495 |

For example, one 64-target poll saved 128 Rust allocations per batch, or two per target. A mixed 1,000-row decode saved 318, while the no-text control stayed at 250 in both versions. The shared one-peer sequential and distinct-peer fleet controls did not show a material median throughput shift.

### Per-call latency and peak RSS

Times are microseconds. MIB latencies cover lookup; native network latencies cover a request after its task starts, not waiting to schedule that task. Python latencies cover one public call, including a complete 64-target batch or 1,000-row decode. RSS is GNU `time`'s invocation high-water mark on Linux (may include helper processes); it is **not** client heap or total simultaneous resident memory across processes.

| Workload | p50 µs: A → B | p95 µs: A → B | p99 µs: A → B | Peak RSS MiB: A → B |
| --- | ---: | ---: | ---: | ---: |
| MIB: exact hit | 0.14 → 0.14 | 0.151 → 0.151 | 0.151 → 0.151 | 62.3 → 62.3 |
| MIB: 128-arc prefix hit | 8.298 → 6.881 | 8.879 → 7.642 | 12.9 → 11.368 | 62.3 → 62.4 |
| MIB: 128-arc miss | 3.846 → 2.694 | 3.921 → 2.895 | 4.041 → 2.975 | 62.3 → 62.3 |
| UDP: one peer, sequential | 20.877 → 21.002 | 23.705 → 23.957 | 29.62 → 30.186 | 4.3 → 4.3 |
| UDP: four sessions, one peer | 258.188 → 257.841 | 348.895 → 340.51 | 412.129 → 392.185 | 4.9 → 4.8 |
| UDP: 16 distinct peers | 221.098 → 220.433 | 284.163 → 286.101 | 322.845 → 331.757 | 5.2 → 5.2 |
| Python: successful 3-OID `get_many` | 40.416 → 40.215 | 44.282 → 42.85 | 51.983 → 50.807 | 24.4 → 24.4 |
| Python: warm poll, one target | 48.268 → 48.583 | 54.161 → 53.923 | 60.366 → 60.16 | 24.3 → 24.3 |
| Python: warm poll, 64 targets | 742.031 → 744.698 | 765.369 → 768.265 | 870.692 → 839.614 | 24.2 → 24.3 |
| Python decode: text, 1,000 rows | 304.759 → 299.245 | 317.482 → 310.026 | 328.575 → 323.592 | 23.8 → 23.6 |
| Python decode: mixed, 1,000 rows | 231.223 → 226.37 | 241.678 → 236.586 | 253.316 → 248.129 | 23.7 → 23.6 |
| Python decode: no text, 1,000 rows | 196.15 → 194.889 | 204.613 → 203.441 | 211.143 → 212.601 | 23.6 → 23.6 |

### Separate native sensitivity check: common dependencies

The primary native releases do **not** share the same resolved dependency graph. For four timing-only controls, a common external Cargo driver linked each exact library source against the same verified registry checksums, active normal/build dependency features and compiled-unit profiles. Both versioned binaries were built fresh and identified themselves independently. These are sensitivity results, not the release binaries; do not combine their timings with the primary table.

| Workload | Rate: A → B | Paired rate change | Paired p95 B/A | Paired p99 B/A |
| --- | ---: | ---: | ---: | ---: |
| MIB: exact hit | 3,122,091 → 3,207,944 | +1.5% | 1.000× | 0.969× |
| MIB: 128-arc miss | 254,773 → 356,303 | +39.7% | 0.745× | 0.849× |
| UDP: four sessions, one peer | 76,966 → 78,974 | +2.6% | 0.966× | 0.947× |
| UDP: 16 distinct peers | 97,932 → 97,702 | −0.4% | 1.005× | 1.000× |

## What the tail warnings do and do not show

Before running, the warning thresholds were lower throughput by more than 5%, higher p95 by more than 5%, or higher p99/RSS by more than 10%. No **individual** rate or RSS pair crossed its threshold. The table below includes **every** individual p95/p99 crossing, including the separate common-dependency runs. Nothing was trimmed or retried. One machine and six pairs cannot resolve every tail effect; do not use median wall throughput as an SLA.

| Comparison | Workload | Metric | Pair number: B/A |
| --- | --- | --- | --- |
| native | MIB: exact hit | p95 | 6: 1.064× |
| native | UDP: four sessions, one peer | p95 | 6: 1.194× |
| native | UDP: four sessions, one peer | p99 | 6: 1.166× |
| native | UDP: 16 distinct peers | p99 | 4: 1.114× |
| python | Python: warm poll, 64 targets | p99 | 5: 2.675× |
| python | Python decode: mixed, 1,000 rows | p95 | 1: 1.064× |
| python | Python decode: mixed, 1,000 rows | p99 | 1: 2.119× |
| python | Python decode: no text, 1,000 rows | p99 | 3: 2.151×, 5: 2.337× |
| common graph | MIB: exact hit | p95 | 2: 1.142× |
| common graph | MIB: 128-arc miss | p95 | 3: 1.155×, 6: 1.209× |
| common graph | MIB: 128-arc miss | p99 | 3: 1.298×, 6: 1.264× |
| common graph | UDP: 16 distinct peers | p99 | 2: 1.115×, 6: 1.204× |

## Error paths: correctness, not speed

A separate loopback fixture counted datagrams from Python `V2cClient.get_many` with retries disabled. A successful three-OID batch (including a duplicate) sent one request in each version. A valid but short reply, or a `genErr` response, still caused one batch and three single-OID requests in both versions; the returned values and their order were checked.

| Failure injection | v0.2.4 | Candidate v0.2.5 |
| --- | --- | --- |
| Silent peer, three OIDs | `TimeoutError`; batch + 3 singles (4 datagrams) | `TimeoutError`; original batch only (1) |
| Two valid OIDs plus an invalid one | `ValueError`; 2 singleton datagrams | `ValueError`; no datagrams |

Less network traffic on error is a behavior correction. There is no timing ratio between paths that performed different work. These counts are v2c; the separate [installed-wheel compatibility check](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52368429216/job/161978065399) also exercises the authenticated Python v3 regression. Neither test is a fresh v3 performance measurement.

## Reproduce and inspect

- **Exact source.** A `d2575091c4f7c177a517e21a93382eb16eb275a8`; B `f9951914d39587fa48edd74e23dd62051d93325b`; [frozen driver and workflow](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/0da80cea2f9abe06196572d5c97e3c17558400cd/.github/bench/release-pair) at `0da80cea2f9abe06196572d5c97e3c17558400cd`. The transient CI job is not part of the shipping source. Both arms used identical drivers, fixtures and checks. The shared 5K fixture's generated JSON SHA-256 was `0c404dff715e8d82f4883d7c5556211a816fbeca000d052afea9328b46c7675e`.
- **Environment.** One GitHub-hosted Ubuntu 24.04 x86-64 runner, kernel 7.0.0-1020-azure, AMD EPYC 9V45, Rust/Cargo 1.101.0, CPython 3.12.3, maturin 1.17.2. Client processes were pinned to CPUs 0–1; the standalone Python fixture was on CPU 3. Native shared-UDP fixtures run on a two-worker Tokio runtime on CPUs 0–1. This is local loopback, not a physical device or WAN benchmark. Four CPUs were visible; the cgroup CPU/memory quotas were not available.
- **Build isolation.** Distinct detached source, Cargo build and target directories, separate release binaries and `cp310-abi3-manylinux_2_34_x86_64` wheels. Each wheel was installed without network/dependencies in its own venv and imported outside the checkout; extension/version/hash and clean vs counting flavor were checked. The timed build has no allocator meter. The separate counted build calibrates known allocation behavior. Requested bytes exclude realloc-request bytes (available separately in the data).
- **Lock control.** Primary builds used their own checked-in `--locked` graphs. Native registry/active normal+build inventories differ, including Tokio 1.54.1 → 1.54.2, socket2 0.6.5 → 0.6.7 and tracing 0.1.44 → 0.1.45. The timing driver is standalone; it does not use either release's Criterion version. Standalone Python graphs had the same 59 registry packages/checksums and active normal/build features; the two local package versions changed. No shipping dependency was changed to manufacture parity.
- **Sampling.** Six balanced fresh-process pairs (AB, BA, AB, BA, AB, BA), rotating panel order. Native MIB: 256 warmups then 100,000 timed lookups per arm/pair; native UDP: 16 warm batches then 32,768 GETs. One peer sent a small TimeTicks value sequentially; same/different-peer fan-out used 1,200-byte values, concurrency 32, four sessions sharing one peer or 16 different peers. Python network: 128 warm calls then 20,000 GET/poll-one or 8,192 poll-64 calls. Decode: 32 warm calls then 8,192 decodes of 1,000 rows. Allocation runs use fewer samples and are never used for timing.
- **Checks.** MIB matches and error text were checked; native responses were checked for OID, type, value, count and order as applicable, and zero shared-transport queue drops. Python success checked contents/order, and loopback traffic matched the expected number of requests/replies. OS/kernel drop counters were not measured. Python formatting used identical wire bytes per cohort and full expected outputs. The Python isolated interpreter does not promise a fixed hash salt.
- **Data.** [Raw process records](data/release-v0.2.4-v0.2.5-raw.jsonl), [all paired summaries and six per-pair ratios](data/release-v0.2.4-v0.2.5-summary.jsonl), [source, wheel identity, lock differences, contracts and artifact provenance](data/release-v0.2.4-v0.2.5-provenance.json). There are 336 process records, 128 metric summaries, 16 valid panels, 8,839,296 timed samples and 125,856 allocation samples across all arms, including common-graph controls. [Full job log](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52376763062/job/162006674961) and [original CI artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52376763062/artifacts/18082499841) (60-day retention): ZIP SHA-256 `e1273468525aa4a0b71f5e59cde5ce09dd64690aac561fc9cfc1be33a61f96b2`.

These candidate results are separate from the [generic-vs-production comparison and isolated stage measurements](../benchmarks.md) and the [rejected or deferred Stage D experiments](stage-d-disposition.md). No release, tag or package publication is implied.
