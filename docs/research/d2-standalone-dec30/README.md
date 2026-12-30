# D2 standalone snapshot experiment — December 30, 2026

**HOLD — experimental branch only.** This is a record of the frozen D2-only treatment, not a merged improvement, release benchmark or recommendation to ship. It leaves the conservative v0.2.5 candidate unchanged and issue #36 open. Neither D1, D3 nor D4 is present in the measured treatment. No new measurements were made to produce this archive.

## Exact revisions and evidence

| Item | Revision / evidence |
| --- | --- |
| Unmodified conservative source | [9a6a9eea](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/9a6a9eea29a91f447006821fc173e06c7259b146) |
| A, common concurrency regression only | [693a9c38](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/693a9c38a5860e0f7b84a30327dfc58a677665c9) |
| B, exact standalone D2 runtime delta | [868dbecc](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/868dbecc08b88200acacbe8b5339142a8ee0fdc9) |
| Frozen experimental instrumentation | [24da18b7](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/24da18b7aaf9cc512a5f76610b97325774af5a99) |
| Completed paired run | [52664408212, job 162980355146](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664408212/job/162980355146) |
| Exact ordinary branch CI | [52664408147](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664408147), 13/13 passed |
| Original run artifact | [18206080772](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664408212/artifacts/18206080772), 73,315 bytes, SHA-256 `9fd56173464e371e7b5516d6580f99a35e9cac1f219c95c25459b8c2aaac9bd3` |

A and B have identical test, benchmark fixture and lockfile inputs. Only `src/security/usm/mod.rs` differs between A and B. The old stack-local snapshot patch was replayed exactly on A rather than on a cumulative D1 baseline. Public owning `Vec` state and unrestricted direct-adoption lengths are preserved; short peer IDs copy to wrap-local scratch, oversized IDs retain the full owned fallback. Local trap and proxy semantics stay distinct, and the state transaction and cryptographic code are unchanged.

## Read the archived data

The two gzip members preserve exactly the original JSONL contents, with reproducible gzip header timestamps. They contain only synthetic numeric measurements and fixture labels (no packet payloads, secrets, identities, signed access links or runner identifiers). The compressed archives were decoded in memory, row structure and hashes verified; their original content SHA-256 values agree independently with the job artifact audit.

| File | Row count | Uncompressed bytes | Uncompressed SHA-256 |
| --- | ---: | ---: | --- |
| [raw.jsonl.gz](raw.jsonl.gz) | 1,216 | 463,062 | `763e0b8c5dc174cc2196c14e20a1d9f49784cabd46ee9965d158620237dfb337` |
| [summary.jsonl.gz](summary.jsonl.gz) | 150 | 120,877 | `b4dc74a59eface4d20d2bf76cc2c0e46f129c8d688587ac4fdb908006ff1ae09` |

Compressed SHA-256:

- `raw.jsonl.gz`: `1e3f68a51d24ebf54f4db618cc2f900ee12ec6f015d6de31872fc520c1223da3`
- `summary.jsonl.gz`: `806e5424664b3338658f550ec395c509179dc9786b65f7b19fbdf4f16b0678cd`

Read without writing new files: `gzip -dc raw.jsonl.gz | head -n 1`, `gzip -dc raw.jsonl.gz | sha256sum`, or Python's `gzip.open("raw.jsonl.gz", "rt")`. All observations, not only passing ones, are retained. The independent reconstructed counts, complete metric rows, and allocation details are available in [audit-index.json](audit-index.json), [audit-primary.json](audit-primary.json), [audit-secondary.json](audit-secondary.json), and [audit-allocations.json](audit-allocations.json).

## Controls, validation and provenance

- x86_64 Linux, Rust 1.101.0 (4fe83d837), single pinned CPU 0; separate fresh plain and calibrated allocation executables and build targets. Clock overhead p50/95/99 20/30/31 ns in both arms. The original artifact contains further machine metadata. These are same-runner results, not representative of every CPU or OS.
- Identical `Cargo.lock` SHA-256 `8b96d6e169374ae08b7e0272e1c0046f2c4756bca8a26d1e238345647ee55b38`, fixture SHA-256 `2bfed90047745dd80dc920bc2db0bf4bf5d364e8b3fe39a6e50217ae98ea5e28`. Distinct builds validated using fresh artifacts and identical fixture copies. Binary SHA-256:
  - A-plain: `f981a16b60eb94f790e46c20cc596c6c1f99597246e61a508c93a8a3517f4d1e`
  - B-plain: `398b06260050c351263d4bee929fab8cc180da6a39bc3179b4357990f4dac982`
  - A-alloc: `3d3e16aeb0056627e0d0c49181b4672f0657abc8074d40ba04dd68705a711102`
  - B-alloc: `d5a46f56ec9d2322f66087fe6277b0cfe81251ee36ff877487e95e6bc594620f`
- 32 balanced ABBA/BAAB blocks per primary warm 16-varbind mode: 4,096 checked warmups and 120,000 validated operations per fresh process. Each of 20 secondary panels has six balanced four-process blocks with 30,000 plain and 512 separately counted observations per process, as applicable. Seed 431230. Rank bounds 10th/23rd of 32 for primary; the six secondary block extrema are descriptive conservative bounds. Lower rate bound must be at least 0.95; upper p95 at most 1.05, upper p99/RSS at most 1.10. A limit crossing yields HOLD/UNRESOLVED rather than a claimed regression or pass.
- Exact independent reconstruction: 45,120,000 timed observations, 30,720,000 primary timed, 245,760 counting-only, 1,048,576 warmup, 7,324,032 expected responder replies. Verified all 1,216 rows against the frozen sequence, unique expected process labels and counts, rate denominators, monotone quantiles, output assertions and all summary vectors. No missing/duplicated/excluded observations; zero mismatches in all 150 summaries versus log and artifact. Arithmetic median-of-two used in the harness; geometric duplicate averaging changes none of 110 timing/RSS classifications.
- Each arm passed 41 USM unit tests, 18 v3_manager tests (one ignored), and two affirmative live localhost net-snmp authNoPriv/authPriv matrices. The common concurrency test passes in both: complete owned peer generation tuples after coordinated public adoption/wrapping. Fixed fixture oracle compared 80/80 identical wire messages. No live external device was contacted. Fleet tests exercise two shared managers, one or two localhost peers, and concurrency 16 with **single-varbind** GETs; not 16 managers or 16-varbind fleet GETs. Returned packet values and shared dispatcher counters validated, not kernel-level packet captures. The microbenchmark rate divides validated operations by sum of each measured duration; fleet throughput uses wall clock. Counting measures Rust allocations/requested bytes, not all process allocations or retained heap. Peak RSS is a separate process observation.

## Results and decision

Eight of eight primary threshold checks pass. Peak RSS and allocation results are local to these workloads. Auth16 median rate moves approximately 1.169M → 1.157M wraps/s; noAuth16 2.143M → 2.175M wraps/s. The small opposite rate movements must not be called general throughput improvements. Ratios below are candidate/control (B:A).

| Cohort | Metric | Median ratio | Bound | Individual threshold breaches | Disposition |
| --- | --- | ---: | ---: | ---: | --- |
| wrap/auth/16 | rate | 0.99092 | 0.98368–0.99682 | 0/32 | PASS |
| wrap/auth/16 | p95_ns | 1.01173 | 1.00516–1.01779 | 1/32 | PASS |
| wrap/auth/16 | p99_ns | 1.00580 | 0.94220–1.02718 | 6/32 | PASS |
| wrap/auth/16 | process_maxrss_kib | 0.98785 | 0.98187–1.00620 | 0/32 | PASS |
| wrap/none/16 | rate | 1.01432 | 1.01097–1.01776 | 0/32 | PASS |
| wrap/none/16 | p95_ns | 0.98567 | 0.97963–0.98981 | 0/32 | PASS |
| wrap/none/16 | p99_ns | 0.98580 | 0.97093–1.03854 | 5/32 | PASS |
| wrap/none/16 | process_maxrss_kib | 0.99836 | 0.98876–1.00840 | 0/32 | PASS |

The normal warm 8-byte peer path saves one Rust allocation and eight requested bytes per wrap, including tested auth, noAuth, AES and 3DES modes at 1/16 varbinds. The 32-byte boundary saves one allocation and 32 bytes; 33/96-byte fallbacks, cached connect, cold connect, direct adoption and forced rediscovery remain unchanged in planned allocation controls. Validated request/fleet paths also save one allocation/eight bytes per measured operation. All 26 explicit allocation mechanism guards pass.

Secondary timing gates: 71/80 pass, 9/80 unresolved, zero wholly adverse intervals. Do not discard the following unresolved results:

| Cohort | Metric | Median ratio | Six-block range | Individual threshold breaches | Disposition |
| --- | --- | ---: | ---: | ---: | --- |
| wrap/none/1 | p99_ns | 0.94233 | 0.79695–1.19264 | 1/6 | UNRESOLVED |
| wrap/none/16 | p99_ns | 0.98880 | 0.80676–1.30262 | 1/6 | UNRESOLVED |
| wrap/auth/1 | p99_ns | 1.00212 | 0.83649–1.21509 | 1/6 | UNRESOLVED |
| wrap/auth/16 | p99_ns | 0.96586 | 0.84998–1.17031 | 1/6 | UNRESOLVED |
| wrap/aes/16 | p99_ns | 1.00553 | 0.95851–1.11060 | 1/6 | UNRESOLVED |
| wrap/des3/1 | p99_ns | 0.99676 | 0.97088–1.13718 | 1/6 | UNRESOLVED |
| wrap-id33/auth/1 | p95_ns | 1.00048 | 0.96303–1.14535 | 1/6 | UNRESOLVED |
| wrap-id33/auth/1 | p99_ns | 1.08167 | 0.85346–1.34515 | 3/6 | UNRESOLVED |
| fleet-distinct/aes/16 | p99_ns | 1.00286 | 0.99593–1.11904 | 1/6 | UNRESOLVED |

Primary median-bound success is not per-request or cross-machine equivalence: auth16 p99 exceeded 1.10 in 6/32 primary blocks, noAuth16 in 5/32; same-arm duplicate variation exceeds 10% in 12/64 and 17/64 respectively. Duplicate geometric means do not remove unresolved secondary intervals. In particular, the 33-byte fallback p99 median is 1.08167 with three of six ratios over 1.10 and order sensitivity. The data does not determine a reproducible adverse runtime effect there, or rule one out. All original adverse observations are retained; noise is not used to enlarge thresholds.

**Final disposition: HOLD.** The source/correctness checks and targeted allocation mechanism are promising, but wider timing compatibility is unresolved. Preserve this evidence for independent experimental follow-up. Do not change the conservative release candidate, merge D2, close issue #36, or make release/performance claims based on this archive.
