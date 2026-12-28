# Stage D4: plaintext ScopedPDU fusion was not accepted

> **Experimental result, not in the v0.2.5 candidate.** The measurements below describe the pinned treatment, not the shipping runtime. See the [final Stage D disposition](stage-d-disposition.md).

A draft encoder wrote the plaintext ScopedPDU directly into the final SNMPv3 buffer. It kept the existing auth tag location/stamp after final BER layout and the existing AES/3DES ciphertext path. **The experiment removed allocations but missed its latency and throughput gate on the smallest plaintext GET.** These are measurements of an experimental implementation, not gains in a published version.

The control was [`51cb8bcc`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/51cb8bccea755d7f4151c0446eb89bf5d15374a4), the accepted D3 code plus a common wire oracle. The candidate was [`980ea27b`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/980ea27b1db3fff2c456f6ea00a1b85043f23444). The [run and raw logs](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52334314832/job/161861107416) used the [frozen harness](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/2af5a5c5aa5fe52d7e88b4bca6b24c4f3dfd74dd/.github/bench/d4). The [504 raw rows](stage-d4-plaintext.csv) preserve observations, including unfavorable tails. The original runner [artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52334314832/artifacts/18067187406) has SHA-256 `b869fea66fe9eba706a1d81ec253d869d7ee6d59a8dd0cf768ac61bb4c4fc2e3`.

## Why not ship it?

For one noAuthNoPriv GET varbind, all six paired processes removed one allocation (2 → 1; 210 → 153 requested bytes), but the control sustained 5.94–6.29 million wraps/s versus 5.43–5.89 million for the candidate. Every paired rate ratio fell below the prespecified 0.95 floor (0.8945–0.9442; median 0.9090), and every p95 ratio exceeded 1.05 (1.0585–1.1111; median 1.0611). This is a warm **encoder**, not a measured regression in the complete network GET. The SHA-256 authenticated single-peer GET had median rate ratio 1.0050, p95 0.9975.

The 16-varbind authenticated wrap's p99 was also inconsistent (three of six pairs 1.2410–1.3329; median across all six 1.1205). A single same-peer fleet p99 ratio reached 1.5577. There was no universal latency or throughput improvement, and no inference about why the microbenchmark slowed. A future redesign would need new evidence rather than a repeat intended to obtain a pass.

## Matched results

Six alternating AB/BA pairs, 21 panels, 504 fresh processes on one fixed CPU of the same runner. Locked release builds used Rust 1.101.0, common fixtures and separate target/build directories for each revision and plain vs allocation-instrumented binary; the counting allocator calibrated 1 call/257 bytes. Timing had 30,000 observations/process (20,000 for large payloads); allocation runs had 512. Allocation counts include reallocations and requested sizes, **not retained heap size**. Peak process RSS is in KiB in the CSV. Ratios below are candidate/control medians of paired uninstrumented processes; >1 means faster for rate, slower for latency. Warm micro rates cover wrap time; fleet rate uses wall time. Fleet width 16 is in-flight requests, each one varbind. For other rows the width is the varbind count. `wrap-large` is 1 × 4096 or 16 × 256 value bytes.

| Panel / mode / width | Allocation calls per op (A → B) | Requested bytes per op (A → B) | Rate ratio | p95 ratio | p99 ratio | RSS ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| wrap / none / 1 | 2 → 1 | 210 → 153 | 0.909 | 1.0611 | 1.0787 | 1.0028 |
| wrap / none / 16 | 2 → 1 | 843 → 573 | 0.9926 | 1 | 0.9754 | 1.031 |
| wrap / auth / 1 | 2 → 1 | 234 → 177 | 0.9982 | 1 | 1 | 1.0072 |
| wrap / auth / 16 | 2 → 1 | 867 → 597 | 0.9924 | 1.0071 | 1.1205 | 1.0044 |
| wrap / aes / 1 | 2 → 2 | 246 → 246 | 0.9924 | 1.0218 | 1.0645 | 1.0073 |
| wrap / aes / 16 | 2 → 2 | 879 → 879 | 0.9884 | 1.0184 | 1.0264 | 0.9929 |
| wrap / des3 / 1 | 4 → 4 | 337 → 337 | 0.9998 | 0.9974 | 1.0254 | 0.9902 |
| wrap / des3 / 16 | 4 → 4 | 1381 → 1381 | 0.9961 | 0.9892 | 1.0034 | 1.0028 |
| wrap-large / none / 1 | 4 → 3 | 16733 → 12732 | 1.0687 | 0.9396 | 0.9528 | 0.987 |
| wrap-large / none / 16 | 6 → 4 | 19886 → 8595 | 1.0135 | 0.9879 | 1.044 | 1.0153 |
| wrap-large / auth / 1 | 4 → 3 | 16757 → 12828 | 1.0137 | 0.9852 | 0.9945 | 0.9795 |
| wrap-large / auth / 16 | 6 → 4 | 19910 → 8955 | 1.0097 | 0.9892 | 0.9925 | 0.9886 |
| wrap-large / aes / 1 | 4 → 4 | 16769 → 16769 | 0.9938 | 1.0042 | 1.0142 | 0.9869 |
| wrap-large / aes / 16 | 6 → 6 | 19922 → 19922 | 0.9983 | 1.0008 | 1.0013 | 0.9718 |
| wrap-large / des3 / 1 | 6 → 6 | 25066 → 25066 | 1.0044 | 0.9954 | 0.9905 | 1 |
| wrap-large / des3 / 16 | 8 → 8 | 28765 → 28765 | 0.9977 | 1.0039 | 0.9969 | 0.9961 |
| request-get / auth / 1 | 26.002 → 25.002 | 1899.8301 → 1839.8301 | 1.005 | 0.9975 | 0.9961 | 1.0005 |
| fleet-same / auth / 16 | 30.084 → 29.084 | 4000.4102 → 3940.4102 | 0.9963 | 1.007 | 1.0103 | 0.9791 |
| fleet-same / aes / 16 | 37.084 → 37.084 | 4311.4102 → 4311.4102 | 1.0046 | 0.9994 | 0.9969 | 0.9995 |
| fleet-distinct / auth / 16 | 29.0859 → 28.0859 | 3885.4844 → 3825.4844 | 1.0005 | 1.0006 | 1.002 | 1.0024 |
| fleet-distinct / aes / 16 | 35.0859 → 35.0859 | 4154.4844 → 4154.4844 | 0.9987 | 1.0034 | 1.0092 | 0.9981 |

The runners checked 6,729,024 measured operations across timing and allocation processes. The real loopback workloads reported exactly 1,831,152 successful expected replies including setup; shared-channel drops were checked, kernel loss was not instrumented. All 690 controlled baseline/candidate messages matched byte for byte, with an independent fixture-only TLV walk checking the auth span and actual 127/128 and 255/256 content-length transitions in outer message, ScopedPDU and inner PDU. The release run in each arm exercised the same oracle and passed 61 selected USM and 18 manager tests. The candidate's [live SNMPv3 net-snmp check](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52334187482/job/161860674249) verified authNoPriv and authPriv AES against the local daemon; encrypted 3DES was an internal control only. This checks interoperability, not cryptographic strength.
