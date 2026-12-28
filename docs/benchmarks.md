# Benchmarks (`trishul-snmp v0.2.x`)

This document records reproducible performance benchmarks for `trishul-snmp-rust`:

1. **5-Way Apples-to-Apples (`pysnmp 7.1.32 = 1.00×` Baseline)** — `pysnmp 7.1.32`, pure-Python `trishul-snmp v0.7.2`, `trishul-snmp-rust v0.1.1`, `trishul-snmp-rust v0.2.0` (Native), and `trishul-snmp-rust v0.2.0` (PyO3 `trishul-snmp-rust`).
2. **`v0.2.0` vs `v0.1.1`** (previous Rust release) — struct memory footprint, microbenchmark latency & heap allocations, and UDP loopback throughput.
3. **`trishul-snmp-rust v0.2.0` vs `trishul-snmp` (Python `v0.7.2`) vs `pysnmp 7.1.32`** — microbenchmarks, walk/bulkwalk/responder/fleet/5k-MIB workloads, end-to-end UDP loopback throughput, and cold startup latency.
4. **PyO3 Python Bindings (`trishul-snmp-rust`)** — calling `trishul-snmp-rust v0.2.0` directly from Python across real FFI (with GIL release during Tokio I/O and full Python object marshaling).
5. **`v0.2.3` Hot-Path Optimization Delta** — measured loopback throughput and latency gains from Phase 2 Waves 1–3 optimizations over the `v0.2.2` baseline.
6. [Shared UDP polling and MIB prefix lookup](#shared-udp-polling-and-mib-prefix-lookup) — synthetic fixtures measured at PR #42 before the shared-transport changes in PR #43. These are not v0.2.5 end-to-end release figures.
7. [Stage D results and disposition](benchmarks/stage-d-disposition.md) records the repaired USM benchmark and four experiments. None of their runtime changes is included in the conservative v0.2.5 candidate.
8. [v0.2.4 vs the conservative v0.2.5 candidate](benchmarks/release-v0.2.4-v0.2.5.md): six paired runs of native MIB lookup and shared UDP polling, Python batch requests, warm polling and row decoding, plus common-dependency controls and all tail warnings.

## Running the Criterion Suite

Run all Criterion benchmarks locally with:

```bash
cargo bench --all-features
```

You can also target an individual suite:

```bash
cargo bench --all-features --bench codec
```

| Benchmark file | Coverage |
|---|---|
| `benches/codec.rs` | BER v2c 1-VB `GetRequest` & 25-VB `Response` encode/decode |
| `benches/oid.rs` | `Oid::parse`, `Oid::display`, `Oid::clone`, and prefix matching |
| `benches/usm.rs` | Warm v3 SHA-256/AES-128 `authPriv` wrap and unwrap, with an explicitly established synthetic peer |
| `benches/mib.rs` | Fixture bundle `enrich_varbinds` and 5,000-object MIB `lookup_exact` / `lookup_prefix` |
| `benches/responder.rs` | 1,500-OID bulk load, `lookup_exact`, `lookup_next_many(25)`, and loopback GET / GETBULK |
| `benches/client_loopback.rs` | Sequential & concurrent (16/32-task) v2c GET, 16-target shared-socket fleet polling, 200-OID `walk` & `bulkwalk`, and v3 `authPriv` GET / `bulkwalk` |

---

## 1. 5-Way Apples-to-Apples (`pysnmp 7.1.32 = 1.00×` Baseline)

All five implementations were measured on the same Linux `x86_64` 2-vCPU host (`CPython 3.11.2`, `rustc 1.100.1`) over `127.0.0.1` UDP loopback against a 301-OID `SnmpResponder` (`sysDescr.0` + 200-OID walk table `1.3.6.1.2.1.2.2.1.10.1..=200` + 100 trailing OIDs `1.3.6.1.2.1.2.2.1.11.1..=100`). Figures are medians across 5–7 rounds (15 subprocess runs for cold startup).

| Workload | `pysnmp 7.1.32` (1.00×) | `trishul-snmp` Py `v0.7.2` | `trishul-snmp-rust` `v0.1.1` | **`trishul-snmp-rust` `v0.2.0` (Native)** | **`trishul-snmp-rust` `v0.2.0` (PyO3)** |
|---|---:|---:|---:|---:|---:|
| **500 seq v2c `GET`** | 2,212 req/s (p50 449.6 µs, **1.00×**) | 12,817 req/s (p50 74.0 µs, **5.79×**) | 29,104 req/s (p50 33.4 µs, **13.16×**) | **42,447 req/s** (p50 23.0 µs, **19.19×**) | 29,250 req/s\* (p50 33.0 µs, **13.22×**) |
| **32 × 20 conc v2c `GET`** (640 total) | 2,272 req/s (p50 14,049.4 µs, **1.00×**) | 14,398 req/s (p50 2,202.7 µs, **6.34×**) | 79,655 req/s (p50 374.9 µs, **35.06×**) | **157,559 req/s** (p50 185.8 µs, **69.35×**) | 89,390 req/s\* (p50 354.3 µs, **39.34×**) |
| **200-OID v2c `walk`** (`GetNext`) | 153.92 ms (**1.00×**) | 34.00 ms (**4.53×**) | 7.58 ms (**20.32×**) | **5.37 ms** (**28.69×**) | 5.97 ms (**25.80×**) |
| **200-OID v2c `bulkwalk`** (`-Cr25`) | 20.78 ms (**1.00×**) | 3.26 ms (**6.37×**) | 530.7 µs (**39.15×**) | **270.5 µs** (**76.81×**) | 423.4 µs (**49.07×**) |
| **Cold startup / import** | 104.06 ms (**1.00×**) | 18.31 ms lazy (**5.68×**) / 84.78 ms `V2cManager` (**1.23×**) | 1.08 ms `version` (**96.35×**) / 1.16 ms `--help` (**89.71×**) | **0.99 ms** `version` (**105.11×**) / **1.01 ms** `--help` (**103.03×**) | 11.26 ms `import trishul_snmp_rust` (**9.24×**) |

*\*Cross-process against the same external `SnmpResponder`. Against an in-process responder (see Section 4), PyO3 reaches **37,722 req/s** (p50 `25.5 µs`, **17.05×**) sequential and **98,134 req/s** (p50 `298.5 µs`, **43.19×**) concurrent.*

---

## 1a. `v0.2.3` Hot-Path Optimization Gains (vs `v0.2.2` Baseline)

`v0.2.3` introduces 15 zero-regression optimizations across the BER/USM codec, `RequestDispatcher` (atomic request-ID allocation, direct waiter routing), `SharedUdpTransport` fan-out, `WalkStream`, `SnmpResponder`, and PyO3 marshaling. Same-host UDP loopback measurements (`v0.2.3` vs `v0.2.2`):

| Workload | `v0.2.3` Measured | Gain vs `v0.2.2` |
|---|---:|---:|
| **Sequential v2c `GET`** | **37,442 req/s** | **+9.4%** |
| **32 × 20 concurrent v2c `GET`** | **159,766 req/s** | **+14.1%** |
| **Shared 1-socket multi-target fleet** | **147,176 req/s** | **+20.7%** |
| **200-OID v2c `walk`** (`GetNext`) | **5.3 ms** | **+6.2%** |
| **200-OID v2c `bulkwalk`** (`-Cr25`) | **262.5 µs** | **+15.1%** |
| **Sequential v3 `authPriv` `GET`** | **30,967 req/s** | **+3.6%** |

---

## 2. `v0.2.0` vs `v0.1.1` (Previous Rust Release)

### Struct Memory Footprint (`std::mem::size_of`)

| Type | `v0.1.1` | `v0.2.0` | Delta |
|---|---:|---:|---:|
| `Oid` | 24 B | 56 B | +32 B (+133.3%) |
| `SnmpValue` | 32 B | 32 B | +0 B (+0.0%) |
| `VarBind` | 344 B | 96 B | **-248 B (-72.1%)** |
| `Pdu` | 80 B | 96 B | +16 B (+20.0%) |

*`Oid` stores up to 12 arcs inline (eliminating heap allocations for typical OIDs), while `VarBind` shrank by 72.1% (`344 B` → `96 B`) by boxing optional MIB enrichment metadata.*

### Microbenchmarks (Latency & Heap Allocations)

| Benchmark | `v0.1.1` Median | `v0.2.0` Median | Speedup | `v0.1.1` Allocs/op | `v0.2.0` Allocs/op | Alloc Delta | `v0.1.1` Bytes/op | `v0.2.0` Bytes/op |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| v2c 1-VB `GetRequest` encode | 796.4 ns | 97.5 ns | **8.17×** | 35 | 1 | -97.1% | 451 B | 102 B |
| v2c 1-VB `GetRequest` decode | 374.0 ns | 146.3 ns | **2.56×** | 13 | 2 | -84.6% | 750 B | 102 B |
| v2c 25-VB `Response` encode | 12.16 µs | 2.35 µs | **5.17×** | 633 | 1 | -99.8% | 11,172 B | 870 B |
| v2c 25-VB `Response` decode | 5.63 µs | 1.46 µs | **3.87×** | 224 | 7 | -96.9% | 17,031 B | 3,267 B |
| v3 `authPriv` (SHA-256 + AES-128) warm wrap | 4.56 µs | 809.4 ns | **5.64×** | 136 | 4 | -97.1% | 2,543 B | 317 B |
| v3 `authPriv` (SHA-256 + AES-128) warm unwrap | 1.40 µs | 678.0 ns | **2.07×** | 32 | 8 | -75.0% | 1,427 B | 253 B |
| `Oid::parse` (11 arcs, inline) | 115.5 ns | 61.0 ns | **1.89×** | 4 | 0 | -100.0% | 156 B | 0 B |
| `Oid::display` (11 arcs) | 221.0 ns | 161.9 ns | **1.36×** | 13 | 1 | -92.3% | 298 B | 33 B |
| `Oid::clone` (11 arcs) | 9.1 ns | 6.1 ns | **1.51×** | 1 | 0 | -100.0% | 44 B | 0 B |
| USM `password_to_ku` (SHA-256) | 2.16 ms | 2.10 ms | **1.03×** | 3 | 1 | -66.7% | 1,048,640 B | 32 B |
| USM `stamp_auth` (HMAC-SHA-256, 131 B) | 385.4 ns | 372.8 ns | **1.03×** | 5 | 1 | -80.0% | 476 B | 131 B |
| USM `verify_auth` (HMAC-SHA-256, 131 B) | 325.6 ns | 346.4 ns | **0.94×** | 3 | 0 | -100.0% | 187 B | 0 B |
| MIB `enrich_varbinds` (25 VBs, fixture bundle) | 32.76 µs | 14.41 µs | **2.27×** | 957 | 237 | -75.2% | 35,466 B | 15,616 B |

### End-to-End UDP Loopback Throughput (`127.0.0.1`)

| Workload | `v0.1.1` Total | `v0.2.0` Total | `v0.1.1` Throughput | `v0.2.0` Throughput | Speedup | `v0.1.1` p50 | `v0.2.0` p50 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 500 sequential v2c GET | 17.18 ms | 11.78 ms | 29,104 req/s | 42,447 req/s | **1.46×** | 33.4 µs | 23.0 µs |
| 32 concurrent tasks × 20 v2c GET (640 total, shared `Manager`) | 8.03 ms | 4.06 ms | 79,655 req/s | 157,559 req/s | **1.98×** | 374.9 µs | 185.8 µs |

---

## 3. `trishul-snmp-rust v0.2.0` vs `trishul-snmp` (Python `v0.7.2`) vs `pysnmp 7.1.32`

### Microbenchmarks (Median Latency)

| Benchmark | `trishul-snmp` Python `v0.7.2` | `trishul-snmp-rust v0.2.0` | Rust Speedup |
|---|---:|---:|---:|
| v2c 1-VB `GetRequest` encode | 2.74 µs | 97.5 ns | **28.08×** |
| v2c 1-VB `GetRequest` decode | 5.25 µs | 146.3 ns | **35.91×** |
| v2c 25-VB `Response` encode | 30.22 µs | 2.35 µs | **12.85×** |
| v2c 25-VB `Response` decode | 47.76 µs | 1.46 µs | **32.79×** |
| v3 `authPriv` (SHA-256 + AES-128) warm wrap | 23.40 µs | 809.4 ns | **28.90×** |
| v3 `authPriv` (SHA-256 + AES-128) warm unwrap | 25.01 µs | 678.0 ns | **36.89×** |
| `Oid::parse` / `parse_oid` (11 arcs) | 1.38 µs | 61.0 ns | **22.66×** |
| `Oid::display` / `'.'.join` (11 arcs) | 538.1 ns | 161.9 ns | **3.32×** |
| USM `password_to_ku` (SHA-256, 1 MiB KDF) | 538.55 µs | 2.10 ms | **0.26×** |
| MIB `enrich_varbinds` (25 VBs, fixture bundle) | 103.12 µs | 14.41 µs | **7.15×** |

### Walk, Bulkwalk, Responder, Fleet Polling & 5,000-Object MIB Workloads

| Workload | `trishul-snmp` Python `v0.7.2` | `trishul-snmp-rust v0.2.0` | Rust Speedup |
|---|---:|---:|---:|
| v2c `walk` 200 OIDs (GetNext) | 34.00 ms | 6.49 ms | **5.24×** |
| v2c `bulkwalk` 200 OIDs (`-Cr25`) | 3.26 ms | 372.8 µs | **8.76×** |
| v2c 16 concurrent GET (shared manager) | 2.32 ms (6,885 req/s) | 244.0 µs (65,585 req/s) | **9.53×** |
| v2c 16-target fleet (1 shared UDP socket) | 2.14 ms (7,483 req/s) | 271.6 µs (58,919 req/s) | **7.87×** |
| Responder bulk load (1,500 OIDs) | 1.60 ms | 378.5 µs | **4.22×** |
| Responder `lookup_exact` (1,500 OIDs) | 103.0 ns | 68.4 ns | **1.51×** |
| Responder v2c GET 1 VB (loopback) | 170.3 µs | 31.53 µs | **5.40×** |
| Responder v2c GETBULK `-Cr25` (loopback) | 297.8 µs | 39.53 µs | **7.53×** |
| 5,000-object MIB `lookup_exact` | 2.05 µs | 285.0 ns | **7.18×** |
| 5,000-object MIB `lookup_prefix` | 2.88 µs | 610.2 ns | **4.71×** |

Additional Rust Criterion baselines (`v0.2.0`):

| Criterion Benchmark | Measured Latency / Throughput |
|---|---|
| `v2c_concurrent_32_get` | 380.6 µs (84,080 req/s) |
| `v3_authpriv_get` | 37.98 µs |
| `v3_authpriv_bulkwalk_200` | 443.2 µs |
| `responder/lookup_next_many_25` | 654.8 ns |

### End-to-End Loopback & Cold Startup

See [Section 1](#1-5-way-apples-to-apples-pysnmp-7132--100-baseline) for the full 5-way end-to-end throughput (`42,447 req/s` seq / `157,559 req/s` concurrent — **3.31×** / **10.94×** vs pure Python `trishul-snmp` and **19.19×** / **69.35×** vs `pysnmp`) and cold startup comparison (`0.99 ms` `tsnmp version`, `9.33 ms` empty Python, `11.26 ms` `import trishul_snmp_rust` = `+1.93 ms` overhead, `18.31 ms` lazy `trishul_snmp`, `84.78 ms` `V2cManager`, `104.06 ms` `pysnmp`).

---

## 4. PyO3 Python Bindings (`trishul-snmp-rust`) vs Native Rust & Pure Python

Measured using the release-mode PyO3 `cdylib` (`abi3-py310`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `1.4 MiB`) on the same Linux `x86_64` 2-vCPU host (CPython `3.11.2`). Every measurement crosses the real Python ↔ Rust FFI boundary, releases the GIL (`py.allow_threads`) during Tokio UDP I/O, and returns native Python `list`/`tuple`/`bytes`/`int`/`str` objects.

### Codec, USM v3 & OID Microbenchmarks (Median Latency)

| Workload | Native Rust `v0.2.0` | PyO3 (`trishul-snmp-rust`) | Pure Python `v0.7.2` | PyO3 vs Pure Python | FFI Overhead vs Rust |
|---|---:|---:|---:|---:|---:|
| v2c 1-VB `GetRequest` encode | 97.5 ns | **322.0 ns** | 2,737.4 ns | **8.5×** | 3.3× (+224 ns) |
| v2c 1-VB `GetRequest` decode | 146.3 ns | **546.6 ns** | 5,253.6 ns | **9.6×** | 3.7× (+400 ns) |
| v2c 25-VB `Response` encode | 2.35 µs | **6.00 µs** | 30.22 µs | **5.0×** | 2.6× (+3.65 µs) |
| v2c 25-VB `Response` decode | 1.46 µs | **9.53 µs** | 47.76 µs | **5.0×** | 6.5× (+8.07 µs) |
| v3 `authPriv` (SHA-256 + AES-128) warm wrap | 809.4 ns | **1.32 µs** | 23.40 µs | **17.7×** | 1.6× (+513 ns) |
| v3 `authPriv` (SHA-256 + AES-128) warm unwrap | 678.0 ns | **1.37 µs** | 25.01 µs | **18.2×** | 2.0× (+695 ns) |
| `Oid::parse` (11 arcs) | 61.0 ns | **169.7 ns** | 1,382.2 ns | **8.1×** | 2.8× (+109 ns) |
| `Oid::display` (11 arcs) | 161.9 ns | **276.8 ns** | 538.1 ns | **1.9×** | 1.7× (+115 ns) |

### End-to-End UDP Loopback, Walks & Cold Import (`127.0.0.1`, In-Process Responder)

| Workload | Native Rust `v0.2.0` | PyO3 (`trishul-snmp-rust`) | Pure Python `v0.7.2` | `pysnmp 7.1.32` | PyO3 vs Pure Python | PyO3 vs `pysnmp` |
|---|---:|---:|---:|---:|---:|---:|
| 500 seq v2c GET | 42,447 req/s (11.78 ms, p50 23.0 µs) | **37,722 req/s** (13.26 ms, p50 25.5 µs) | 12,817 req/s (39.01 ms, p50 74.0 µs) | 2,212 req/s (226.0 ms, p50 449.6 µs) | **2.9×** | **17.05×** |
| 200-OID v2c `walk` | 5.37 ms | **5.97 ms** (4.85 ms in-proc) | 34.00 ms | 153.92 ms | **5.7×** (7.0× in-proc) | **25.80×** |
| 200-OID v2c `bulkwalk` (`-Cr25`) | 270.5 µs | **423.4 µs** (353.4 µs in-proc) | 3.26 ms | 20.78 ms | **7.7×** (9.2× in-proc) | **49.07×** |
| 16 concurrent v2c GET (Batch FFI / Tokio fan-out) | 244.0 µs (65,585 req/s) | **249.5 µs (64,118 req/s)** | 2.32 ms (6,885 req/s) | — | **9.3×** | — |
| 16 concurrent v2c GET (Per-call `ThreadPoolExecutor`) | 244.0 µs (65,585 req/s) | 0.63–0.96 ms (16.7k–25.4k req/s) | 2.32 ms (6,885 req/s) | — | **2.4–3.7×** | — |
| 32 × 20 concurrent v2c GET (640 total, Batch FFI) | 157,559 req/s (4.06 ms, p50 185.8 µs) | **98,134 req/s** (6.52 ms, p50 298.5 µs) | 14,398 req/s (44.45 ms, p50 2,202.7 µs) | 2,272 req/s (281.65 ms, p50 14,049.4 µs) | **6.8×** | **43.19×** |
| Cold import (`import trishul_snmp_rust`) | 1.01 ms (`tsnmp`) | **11.26 ms** | 84.78 ms (`V2cManager`) | 104.06 ms | **7.5×** | **9.24×** |

### Architectural Takeaways

- **Coarse-grained operations (`walk`, `bulkwalk`, `get_many`, `SharedPoller`, USM v3 `authPriv`) achieve near-native Rust throughput (6.8×–18.2× over pure Python):** The entire multi-PDU round-trip loop or Tokio task fan-out executes in Rust with the GIL released, crossing FFI only once to materialize the final Python result list.
- **Fine-grained per-item marshaling eats into gains:** Decoding a 25-VB `Response` spends ~84% of its `9.53 µs` allocating 25 Python tuples, strings, and values under the GIL (`6.5×` slower than native Rust, though still `5.0×` faster than pure Python).
- **Tokio batch fan-out (`get_many` / `SharedPoller.poll_v2c`) outperforms Python `ThreadPoolExecutor` by 2.5×–3.8×** by avoiding per-call GIL contention and repeated `block_on` entries.

---

## Methodology & Notes

- **Environment:** All comparisons ran on the same Linux `x86_64` 2-vCPU host using `rustc 1.100.1` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "unwind"`, features `v3,mib`), CPython `3.11.2` with `cryptography` for `trishul-snmp v0.7.2`, and `pysnmp 7.1.32` with `lookupMib=False` and reused `SnmpEngine` / `CommunityData` / `UdpTransportTarget`.
- **Allocation counting:** Heap allocations and bytes/op in Section 2 were measured in a dedicated pass using a counting `#[global_allocator]` wrapper around `std::alloc::System`.
- **`password_to_ku` (SHA-256, 1 MiB RFC 3414 KDF):** Python's `hashlib.sha256` delegates to OpenSSL's hand-tuned x86-64/SHA-NI assembly (`0.54 ms`), whereas Rust's pure-Rust `sha2` crate compiled for generic `x86-64` runs in `2.10 ms` (`0.26×`) while reducing heap usage from `1,048,640 B` to `32 B` (-99.997%). Because `Ku` is cached per passphrase across sessions and fleet-wide via `UsmKeyCache`, this ~1.5 ms difference is a one-time cold setup cost, while warm per-packet `authPriv` wrap/unwrap is **28.9×–36.9× faster** in Rust.
- **Standalone `verify_auth` zero-allocation trade-off:** The standalone `verify_auth` helper drops heap allocations from 3 (`187 B`) to 0 (`0 B`) via streaming 3-slice HMAC verification (`346.4 ns` vs `325.6 ns`, `0.94×`), bound by one-shot HMAC key-schedule setup. Inside `UsmModel::unwrap_message` (measured by `v3 authPriv warm unwrap`), the cached pre-keyed `CompiledAuthKey` template eliminates key-schedule setup and delivers a **2.07×** end-to-end speedup over `v0.1.1`.

---

## Shared UDP polling and MIB prefix lookup

**Unreleased, measured 2026-12-27 UTC ([PR #42](https://github.com/tosumitdhaka/trishul-snmp-rust/pull/42)).**

These are two different comparisons. The fleet test compares two **existing** dispatcher paths on one revision. The MIB test compares the **same workload before and after** borrowing OID prefix slices. Both used synthetic fixtures; neither is a comparison with a published release.

### Fleet: compare the actual dispatchers

The generic arm calls `RequestDispatcher::new`; the production arm calls `Manager::connect_v2c_shared` on a fresh shared socket. Both use loopback responders, zero retries, a two-second timeout and the same concurrency. Each reply must contain the expected OID and peer/session-specific value. At [`a8fd68f`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/a8fd68f657f77c4cd8d4b049f642ac92140e3412), all **688,128 measured GETs** passed, with no timeouts, response errors or reported channel drops.

Each of seven configurations ran in six fresh generic/production process pairs, alternating which arm went first. Each process warmed up with 512 GETs and measured another 8,192 in batches of the stated concurrency. Rows below are medians of six per-process measurements (49,152 measured GETs per row). Latencies are measured **around the awaited GET**, not from task submission; they exclude time waiting to start the task. Throughput is validated GETs divided by total measured batch time, including scheduling and validation. RSS is the whole process's Linux high-water mark, including the local responders and measurement harness, **not** memory per request.

| Peers / sessions per peer / concurrency | Dispatcher | GET/s | Per-request p50 / p95 / p99 (µs) | Peak RSS (KiB) | Paired production/generic GET/s, median (min–max) |
|---|---|---:|---:|---:|---:|
| 1 / 1 / 1 | generic | 25860 | 16.9 / 37.0 / 47.9 | 4064 | – |
| 1 / 1 / 1 | production | 22226 | 20.1 / 39.3 / 48.2 | 4020 | 0.8338 (0.7265–0.9999) |
| 1 / 1 / 16 | generic | 117057 | 78.5 / 107.1 / 119.7 | 4190 | – |
| 1 / 1 / 16 | production | 120409 | 75.4 / 104.3 / 115.1 | 4192 | 1.026 (1.018–1.090) |
| 1 / 1 / 32 | generic | 130217 | 135.0 / 196.0 / 210.2 | 4168 | – |
| 1 / 1 / 32 | production | 133715 | 130.4 / 193.1 / 207.8 | 4232 | 1.017 (0.975–1.052) |
| 16 / 1 / 16 | generic | 123664 | 82.8 / 111.7 / 124.6 | 4418 | – |
| 16 / 1 / 16 | production | 127712 | 80.6 / 108.8 / 120.8 | 4436 | 1.038 (1.009–1.055) |
| 16 / 1 / 32 | generic | 130050 | 147.8 / 213.7 / 233.0 | 4448 | – |
| 16 / 1 / 32 | production | 133798 | 144.9 / 207.1 / 222.4 | 4520 | 1.050 (0.966–1.099) |
| 1 / 2 / 16 | generic | 116435 | 79.8 / 107.8 / 120.6 | 4108 | – |
| 1 / 2 / 16 | production | 117619 | 78.6 / 108.1 / 120.8 | 4132 | 1.012 (0.995–1.033) |
| 1 / 2 / 32 | generic | 125422 | 146.4 / 210.3 / 231.1 | 4120 | – |
| 1 / 2 / 32 | production | 129173 | 139.5 / 202.7 / 223.9 | 4084 | 1.030 (1.011–1.074) |

With one peer and one request at a time, production was slower in all six pairs. At 16 peers and concurrency 32 it had higher median throughput and a lower median p99, but two of the six throughput pairs favored generic. Use the workload-specific result, not a universal dispatcher speedup. These measurements use an Intel Xeon 6975P-C runner (Ubuntu 26.04.1, Linux 7.0.0-1021-aws), `rustc` 1.101.0, CPUs 0–1 and two Tokio workers. They are not comparable with the earlier generic-only benchmark or with the separate AMD runner below.

[Exact latency/RSS harness and commands](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/a8fd68f657f77c4cd8d4b049f642ac92140e3412/.github/workflows/stage-b-fleet-latency.yml) · [Job log](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52165255396/job/161307324200) · [Raw nanoseconds, per-process CSV and provenance; 30-day retention](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52165255396/artifacts/17997333479), SHA-256 `a4bf5fe0715d06123c663055c6dbb62a3dedb3bf61c069b054d92fba21927968`. To run the retained, uninstrumented Criterion cases: `cargo bench --locked --all-features --bench client_loopback -- 'client_loopback/(v2c_fleet_16_shared_udp|shared_)'`.

### MIB: avoid constructing an owned OID for each shorter prefix

[Baseline `0a977c5`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/0a977c57b81573bc9cd07e52ac5962e146db0adb) and [candidate `bfc4ba9`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/bfc4ba9954b47e29e343e6420d43b03a77aac61f) use the identical 5,000-object bundle, prebuilt queries, lockfile and benchmark harness on the [post-#41 base](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/a4b705edb48d9553d5d67742414ef9cd347f940f). Only the candidate probes the ordered indexes using borrowed arc slices. Both preserve sidecar precedence and return the same owned match or unknown-OID error. Six alternating baseline/candidate process pairs used Criterion 0.8.2 (20 samples, 1 s warmup, 2 s measurement per case) on one AMD EPYC 9V74 runner, Ubuntu 26.04.1, Linux 7.0.0-1024-azure, `rustc` 1.101.0, affinity CPUs 0–1. Times are medians of six process-level median estimates; ratios are paired baseline/candidate times, not ratios of the table medians.

| Query | ns/lookup, baseline → candidate | Paired time ratio, median (min–max) | Allocations/lookup | Bytes requested/lookup |
|---|---:|---:|---:|---:|
| Exact (9 arcs) | 215.6 → 213.0 | 1.0040 (0.9644–1.0298) | 5 → 5 | 48 → 48 |
| Prefix (11 arcs) | 444.6 → 405.8 | 1.0989 (1.0873–1.1104) | 6 → 6 | 56 → 56 |
| Prefix (13 arcs) | 664.1 → 605.2 | 1.0976 (1.0574–1.1196) | 7 → 7 | 116 → 116 |
| Miss (13 arcs) | 713.8 → 536.0 | 1.3251 (1.2912–1.3696) | 2 → 2 | 81 → 81 |
| Prefix (14 arcs) | 753.7 → 714.0 | 1.0494 (1.0177–1.0858) | 8 → 7 | 176 → 124 |
| Miss (14 arcs) | 761.3 → 583.3 | 1.3042 (1.2743–1.3445) | 3 → 2 | 136 → 84 |
| Prefix (32 arcs) | 2625.3 → 2371.1 | 1.0966 (1.0653–1.1209) | 26 → 7 | 1940 → 268 |
| Miss (32 arcs) | 1609.5 → 1256.6 | 1.2724 (1.2552–1.2990) | 21 → 2 | 1810 → 138 |
| Prefix (128 arcs) | 12396.0 → 11335.7 | 1.0926 (1.0881–1.1035) | 122 → 7 | 33236 → 1036 |
| Miss (128 arcs) | 6354.4 → 4786.3 | 1.3335 (1.2918–1.3467) | 117 → 2 | 32626 → 426 |

On a 128-arc miss the borrowed probes eliminated **115 allocations and 32,200 requested bytes per lookup**. At 13 arcs, the shorter probe keys already fit inline, so allocation counts did not change. Short exact lookups were effectively unchanged. The result or error still owns data: the optimization does not make lookups allocation-free. A separate calibrated single-threaded probe counted 1,000 warmed lookups per case, independently of Criterion; counts above were identical across all six pairs. Reallocations are excluded from the allocation/byte columns: each miss made one extra reallocation before and after, with unchanged requested size; successful lookups made none. Requested bytes are not measured RSS.

The original 16-target Criterion control in this **earlier** run measured production at 1.0203× generic throughput on the candidate. It used fixed generic-then-production order and a different host and harness from the supplemental latency run; those figures should not be combined.

[Exact MIB timing/allocation commands](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/bfc4ba9954b47e29e343e6420d43b03a77aac61f/.github/workflows/stage-b-measurements.yml) · [Job log with all six medians and confidence intervals](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52161567378/job/161295474280) · [Raw Criterion samples and allocation CSVs; 30-day retention](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52161567378/artifacts/17997261652), SHA-256 `d2e2a39bb13f4397f89229ae5dfc7a263151ac29109e6ea9ba6fba700df30705`. To run the retained time benchmarks: `cargo bench --locked --all-features --bench mib -- 'mib/lookup_'`. The allocator and latency probes were measurement tools, not changes to the library or permanent CI jobs.

## Shared receive buffers: four-session fan-out and full queues

**Unreleased experiment for [#34](https://github.com/tosumitdhaka/trishul-snmp-rust/issues/34), [PR #43](https://github.com/tosumitdhaka/trishul-snmp-rust/pull/43).** When four polling sessions share one peer, a single inbound packet can be delivered to four subscribers. The baseline copied the packet before checking each subscriber's bounded queue. The candidate checks for a free slot first. Specialized dispatchers can share one immutable `Arc<[u8]>` on multi-subscriber peers; public callers still receive independent, mutable vectors. A sole subscriber still takes the owned-vector path.

**Result:** For four sessions polling 1,200-byte values at concurrency 32, the candidate requested about three fewer allocations per operation (24.03 → 21.03) and 3,750 fewer bytes (43,015 → 39,265). Median paired throughput was 1.0334× baseline; per-request p99 was 0.9465× baseline. Both improved in all six pairs. A single specialized subscriber did not save allocations; its small sequential GET throughput varied little (1.0051× paired median). The results do not imply an improvement for every topology or for deployed networks.

### Experiment

The [baseline](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/35bd0edbfe62a49f4f6e17b118c218952e1127a3) adds only the measurement harness to [post-#42 main](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/d3f339fc7ea8a3ac8bd74ffb4e2d0ac726b6e46b). The [candidate](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/b3c2d1fc46db3cf799703727e989defc837c5024) uses the same fixtures, lockfile and optimized build flags. Six alternating baseline/candidate process pairs per topology ran on one AMD EPYC 7763 runner (Linux 7.0.0-1024-azure, x86-64, Rust and Cargo 1.101.0), pinned to CPUs 0–1 with two Tokio workers. Time and allocation measurements used separate executables. The 14 existing Criterion fleet arms also smoke-tested on both revisions; the timings below are from the matched workload, not from those smoke tests or a comparison against a published release.

Topology labels are **peers / sessions per peer / concurrent requests**. Small GETs return a `TimeTicks` value. The 1,200 B GET returns that many octets in its value, not a 1,200-byte wire packet. BULK is one GETBULK operation returning 16 checked varbinds, each with a 64-byte value. Both dispatcher arms used loopback, the same two-second request timeout and zero retries. Each non-pressure process warmed 512 operations and validated 8,192 measured responses, including status, response count, OIDs and values. Across both revisions and six pairs, 1,081,344 timed GET/GETBULK operations completed with no reported channel drops.

The **Queue** controls use raw public subscribers: three prefilled 256-slot queues and one paced, consuming subscriber on the same peer. For each revision and packet size, 12,288 measured datagrams reached the active consumer and exactly 36,864 deliveries were dropped at the three full queues. Each stored packet's sequence and payload were checked. These are expected channel-delivery drops, not lost network datagrams. With 4,096-byte packets, reserving before copying cut allocation calls per datagram from 5 to 2 and requested bytes from 16,576 to 4,320 without changing those counts.

### Timings and allocation counts

Cells show baseline → candidate medians of six process measurements. GET latency measures the awaited client operation (not time until the task starts); pressure latency includes sending the packet and receiving it at the active subscriber. Throughput includes batch scheduling and validation. RSS is the whole process's high-water mark, including the local responder and harness, not per-packet memory.

| Case | Operations/s | p50 / p95 / p99 (µs) | Peak RSS (KiB) |
|---|---:|---:|---:|
| Prod 1/1/1 small GET | 11,761 → 11,811 | 53.3 / 65.7 / 73.3 → 53.5 / 65.8 / 73.3 | 3,800 → 3,830 |
| Prod 16/1/16 small GET | 55,074 → 55,138 | 201.7 / 253.1 / 269.9 → 201.0 / 253.1 / 270.4 | 4,358 → 4,354 |
| Prod 16/1/32 small GET | 62,945 → 62,841 | 345.9 / 445.0 / 486.4 → 346.2 / 445.9 / 490.7 | 4,426 → 4,446 |
| Generic 16/1/16 small GET | 54,309 → 54,178 | 203.4 / 256.2 / 276.0 → 203.5 / 256.5 / 274.4 | 4,428 → 4,352 |
| Generic 1/2/16 small GET | 50,654 → 51,044 | 217.3 / 259.2 / 285.2 → 217.6 / 258.6 / 279.3 | 3,968 → 3,902 |
| Prod 1/2/16 small GET | 51,312 → 51,401 | 215.9 / 257.0 / 285.2 → 214.7 / 255.8 / 282.8 | 3,942 → 3,938 |
| Prod 1/4/32 small GET | 52,099 → 52,974 | 402.4 / 498.2 / 560.5 → 394.2 / 491.8 / 552.5 | 3,984 → 4,008 |
| Prod 1/1/16 1200 B GET | 49,289 → 49,371 | 224.5 / 274.0 / 297.1 → 225.0 / 273.4 / 297.4 | 4,222 → 4,334 |
| Prod 1/2/16 1200 B GET | 47,475 → 47,679 | 231.6 / 279.5 / 314.5 → 231.2 / 278.9 / 312.0 | 4,192 → 4,210 |
| Prod 1/4/32 1200 B GET | 46,144 → 47,614 | 441.2 / 563.0 / 649.6 → 426.9 / 548.2 / 617.4 | 4,402 → 4,454 |
| Prod 1/4/16 BULK | 34,557 → 35,440 | 304.7 / 389.0 / 419.3 → 298.5 / 374.3 / 407.7 | 4,340 → 4,216 |
| Queue 1/4/1 64 B | 30,319 → 30,344 | 32.1 / 34.5 / 50.2 → 32.1 / 34.5 / 50.2 | 3,810 → 3,846 |
| Queue 1/4/1 4096 B | 28,979 → 29,267 | 33.4 / 36.0 / 52.2 → 33.1 / 35.6 / 52.3 | 6,680 → 6,642 |

The separate calibrated counting process includes other Rust allocations in the workload (Tokio, manager, responder and harness), not just the receive buffer. Reallocation requests are shown separately, not included in byte or allocation-call totals. Generic controls kept their call counts but requested about 32 extra bytes per operation with 16 peers and 64 extra bytes with two sessions on one peer.

| Case | Allocation calls/op | Requested bytes/op | Reallocation calls/op | Requested reallocation bytes/op |
|---|---:|---:|---:|---:|
| Prod 1/1/1 small GET | 14.000 → 14.000 | 3,019.0 → 3,019.0 | 0.0 → 0.0 | 0.0 → 0.0 |
| Prod 16/1/16 small GET | 13.066 → 13.066 | 2,956.6 → 2,956.6 | 0.0 → 0.0 | 0.0 → 0.0 |
| Prod 16/1/32 small GET | 13.035 → 13.035 | 2,954.4 → 2,954.4 | 0.0 → 0.0 | 0.0 → 0.0 |
| Generic 16/1/16 small GET | 16.066 → 16.066 | 3,663.6 → 3,695.6 | 0.0 → 0.0 | 0.0 → 0.0 |
| Generic 1/2/16 small GET | 19.063 → 19.063 | 3,996.5 → 4,060.5 | 0.0 → 0.0 | 0.0 → 0.0 |
| Prod 1/2/16 small GET | 15.063 → 14.063 | 3,096.0 → 3,069.0 | 0.0 → 0.0 | 0.0 → 0.0 |
| Prod 1/4/32 small GET | 19.031 → 16.031 | 3,380.5 → 3,259.5 | 0.0 → 0.0 | 0.0 → 0.0 |
| Prod 1/1/16 1200 B GET | 15.063 → 15.063 | 13,760.5 → 13,760.5 | 2.0 → 2.0 | 3,735.0 → 3,735.0 |
| Prod 1/2/16 1200 B GET | 18.063 → 17.063 | 23,514.0 → 22,277.0 | 2.0 → 2.0 | 3,739.5 → 3,739.5 |
| Prod 1/4/32 1200 B GET | 24.031 → 21.031 | 43,015.5 → 39,265.3 | 2.0 → 2.0 | 3,741.8 → 3,741.8 |
| Prod 1/4/16 BULK | 100.062 → 97.064 | 47,741.1 → 43,758.3 | 2.0 → 2.0 | 3,060.0 → 3,060.0 |
| Queue 1/4/1 64 B | 5.000 → 2.000 | 448.0 → 288.0 | 0.0 → 0.0 | 0.0 → 0.0 |
| Queue 1/4/1 4096 B | 5.000 → 2.000 | 16,576.0 → 4,320.0 | 0.0 → 0.0 | 0.0 → 0.0 |

**Paired candidate/baseline ratios**, median (min–max) across six process pairs. Above 1 means more throughput, higher tail latency, or higher peak RSS, respectively. The paired medians need not equal the ratios of the table medians.

| Case | Operations/s | p99 latency | Peak RSS |
|---|---:|---:|---:|
| Prod 1/1/1 small GET | 1.0051 (0.9955–1.0080) | 0.9939 (0.9860–1.0214) | 1.0121 (0.9705–1.0888) |
| Prod 16/1/16 small GET | 1.0022 (0.9912–1.0135) | 0.9992 (0.9829–1.0124) | 0.9968 (0.9393–1.0187) |
| Prod 16/1/32 small GET | 0.9978 (0.9866–1.0127) | 1.0003 (0.9567–1.0504) | 1.0242 (0.9563–1.0372) |
| Generic 16/1/16 small GET | 0.9978 (0.9892–1.0057) | 0.9938 (0.9767–1.0108) | 0.9949 (0.9467–1.0279) |
| Generic 1/2/16 small GET | 1.0077 (0.9996–1.0133) | 0.9839 (0.9716–0.9947) | 0.9834 (0.9312–1.0248) |
| Prod 1/2/16 small GET | 0.9989 (0.9945–1.0211) | 0.9996 (0.9487–1.0062) | 0.9864 (0.9421–1.0597) |
| Prod 1/4/32 small GET | 1.0131 (0.9968–1.0450) | 0.9940 (0.9530–1.0163) | 0.9991 (0.9696–1.0400) |
| Prod 1/1/16 1200 B GET | 0.9986 (0.9944–1.0070) | 1.0065 (0.9785–1.0164) | 1.0118 (0.9943–1.0362) |
| Prod 1/2/16 1200 B GET | 1.0053 (0.9659–1.0101) | 0.9903 (0.9391–1.0500) | 1.0034 (0.9924–1.0363) |
| Prod 1/4/32 1200 B GET | 1.0334 (1.0181–1.0590) | 0.9465 (0.9261–0.9848) | 1.0037 (0.9864–1.0416) |
| Prod 1/4/16 BULK | 1.0277 (1.0173–1.0302) | 0.9726 (0.9464–0.9881) | 0.9723 (0.9613–0.9991) |
| Queue 1/4/1 64 B | 1.0009 (0.9947–1.0128) | 1.0033 (0.9627–1.0724) | 1.0038 (0.9760–1.0389) |
| Queue 1/4/1 4096 B | 1.0092 (0.9993–1.0173) | 0.9955 (0.9598–1.0332) | 1.0003 (0.9781–1.0114) |

[Exact timing and allocation commands](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/b3c2d1fc46db3cf799703727e989defc837c5024/.github/workflows/stage-c34.yml) · [Matched job log](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52186643815/job/161376463342) · [Raw durations, process CSVs and provenance; 30-day retention](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52186643815/artifacts/18007360651), SHA-256 `b8cba017b6502b6aebd6d6050782b42b88d4ed6ff4c8f62d5589ca3380474523`. The temporary probes, allocator and workflow are not part of the shipping library or regular CI.

### Rust 1.88 V3 compatibility check

The [first MSRV test run](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52186643688/job/161376463538) saw a timeout on the first manager's GET after **both** authenticated sessions had connected, using two distinct peers, a 300 ms timeout and zero retries. Those peers did not use the multi-subscriber Arc path; other shared routing code did change. The original test and its timeout were left unchanged.

The [matched Rust 1.88 diagnostic](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52193283868/job/161397798353) recorded every process, alternating revisions on the same runner. On **each** revision: 20/20 runs of the unchanged failing test, 6/6 runs of its original 17-test parallel suite, 10/10 runs of the added same-peer regression and 2/2 runs of the expanded 18-test suite passed. Both revisions received the same test-only overlay for the last two groups. All **76 process outcomes** passed, as did the [ordinary workspace MSRV job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52193283838/job/161397798547). The new regression verifies two independent discovery exchanges, distinct authenticated GET results, owned mutable raw-observer frames and orderly deregistration on one shared peer. The original timeout was **not reproduced**; its cause remains unexplained. No timeout, retry, authentication or shipping code was changed to make it pass.

[Diagnostic commands and exact tested revisions](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/d73d6b191903a8836a9d4b5ad81464b343154575/.github/workflows/stage-c34.yml) · [Per-process outputs and provenance; 30-day retention](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52193283868/artifacts/18009621359), SHA-256 `9d41b2160caeddd19d7a37fd57052c9b01bb2f8cf3fb00443ca02e83be86b208`.

## Python SharedPoller: two fewer Rust allocations on a warm cache hit

A Python `SharedPoller.poll_v2c` target supplies owned host and community strings. The old binding cloned both to look up its session cache. The candidate moves them into the same `(host, port, community)` key and borrows the strings when building a configuration on a miss. The cache type, cap, locking, duplicate-manager cleanup, result ordering, retries and public API are unchanged.

**Result:** all ten warm configurations used two fewer Rust allocation calls per completed target in all six matched pairs. At 64 warm targets in a batch, allocations fell from **13.109 to 11.109 calls/target**; requested bytes fell from **2,719 to 2,699/target**. The fixture host and community strings total 20 bytes. The byte result is approximate across configurations, not a guarantee for other inputs. Unique cold misses showed no consistent allocation reduction. Nothing here establishes a general throughput improvement or lower RSS.

### Initial matrix: what was measured

The [initial job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52208121063/job/161445317463) compared the [baseline](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/b389ea567fb62de2e6ac049a2456ae233a3b76e8) and [candidate](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/fe66ee631ba502150b0ff9d50998de20338ccc9d) release builds of the real PyO3 extension: Ubuntu 24.04, Rust 1.101.0, CPython 3.12.11, locked dependencies, two Tokio workers. Client and synthetic UDP responder ran on distinct CPU sets on one runner. Each of 16 configurations used six alternating baseline/candidate process pairs, once for timing and separately with a calibrated extension allocator: **384 fresh client processes**. Python target inputs were prebuilt in both arms. Each call validated returned OIDs, values, lengths and order; fixture request/response counts had to match the number of completed targets. Timeout was 2 seconds, retries zero, and max concurrency 32.

- **Warm single**: one GET call at a time, rotating through the stated number of cached peers. **Warm/cold batch**: one call polls all stated peers, using a warmed cache or a fresh poller respectively. **Duplicate warm/cold**: all entries use the same session key, with alternating OIDs. Cold poller construction/close happen outside call timing.
- **Allocation counts** cover extension-side Rust allocation requests during the public call, including its async work. They are not a Python heap profile, responder allocations, live memory, or allocator counts tagged to individual keys. Reallocation events were tracked separately in the raw data. **Peak RSS** is Linux high-water memory for the entire client process, including Python and setup, not a measurement of cache size.
- Each arrow joins the two arm medians. Each Δ is the median of the six paired differences, with its full minimum–maximum range. The difference of arm medians need not equal the median paired difference. The raw CSV also records per-cell p50/p99, throughput/RSS deltas and reallocations.

| Topology and targets | Rust alloc calls/target | Paired Δ calls [range] | Requested bytes/target | Paired Δ bytes [range] |
| --- | ---: | ---: | ---: | ---: |
| warm-single 1 | 20.016 → 18.016 | -2.000 [-2.000, -2.000] | 3298.500 → 3278.500 | -20.000 [-20.000, -20.000] |
| warm-single 16 | 20.000 → 18.000 | -2.000 [-2.000, -2.000] | 3286.000 → 3266.000 | -20.000 [-20.062, -19.938] |
| warm-single 64 | 20.000 → 18.000 | -2.000 [-2.000, -2.000] | 3286.000 → 3266.000 | -20.000 [-20.016, -19.984] |
| warm-single 256 | 20.000 → 18.000 | -2.000 [-2.000, -2.000] | 3286.000 → 3265.996 | -20.002 [-20.012, -19.992] |
| warm-batch 1 | 20.000 → 18.000 | -2.000 [-2.000, -2.000] | 3286.000 → 3266.000 | -20.000 [-20.000, -20.000] |
| warm-batch 16 | 13.438 → 11.438 | -2.000 [-2.000, -2.000] | 2746.000 → 2726.000 | -20.000 [-20.000, -20.000] |
| warm-batch 64 | 13.109 → 11.109 | -2.000 [-2.000, -2.000] | 2719.000 → 2699.000 | -20.000 [-20.016, -20.000] |
| warm-batch 256 | 13.027 → 11.027 | -2.000 [-2.000, -2.000] | 2712.250 → 2692.246 | -20.002 [-20.004, -19.992] |
| cold-batch 1 | 34.250 → 34.333 | +0.083 [-0.250, +0.250] | 22712.750 → 28174.000 | +5461.250 [-16383.750, +16383.750] |
| cold-batch 16 | 25.990 → 25.995 | 0.000 [-0.005, +0.016] | 9147.779 → 9489.107 | +0.003 [-341.339, +1023.984] |
| cold-batch 64 | 25.310 → 25.312 | 0.000 [0.000, +0.003] | 6578.695 → 6749.354 | 0.000 [-0.003, +170.661] |
| cold-batch 256 | 25.094 → 25.094 | 0.000 [0.000, +0.001] | 5978.333 → 5978.337 | +0.001 [-0.001, +85.332] |
| dup-warm 16 | 13.443 → 11.443 | -2.000 [-2.000, -2.000] | 2750.167 → 2730.167 | -20.000 [-20.000, -20.000] |
| dup-warm 32 | 13.221 → 11.221 | -2.000 [-2.000, -2.000] | 2730.083 → 2710.083 | -20.000 [-20.000, -20.000] |
| dup-cold 16 | 14.797 → 12.961 | -1.875 [-2.109, -1.570] | 5909.438 → 5654.105 | -17.145 [-1004.531, +940.289] |
| dup-cold 32 | 13.846 → 11.912 | -1.936 [-1.984, -1.879] | 4597.314 → 4338.646 | -15.701 [-532.488, +502.129] |

| Topology and targets | Targets/s | p95 per public call (µs) | Paired Δ p95 (µs) [range] | Client peak RSS (KiB) |
| --- | ---: | ---: | ---: | ---: |
| warm-single 1 | 14775 → 14765 | 80.697 → 79.149 | -1.873 [-270.017, +0.248] | 16878 → 16884 |
| warm-single 16 | 14683 → 14818 | 81.428 → 79.570 | -1.497 [-4.396, +0.531] | 16958 → 16958 |
| warm-single 64 | 14693 → 14643 | 80.266 → 79.575 | -0.656 [-2.945, +1.603] | 17074 → 17080 |
| warm-single 256 | 14431 → 14543 | 81.358 → 80.461 | -0.541 [-1.883, +1.420] | 17920 → 17912 |
| warm-batch 1 | 14589 → 14676 | 81.519 → 80.465 | -0.155 [-4.997, +3.584] | 16940 → 16886 |
| warm-batch 16 | 68854 → 69021 | 251.945 → 251.465 | -0.085 [-9.234, +1.802] | 16898 → 16914 |
| warm-batch 64 | 82304 → 82898 | 870.464 → 817.850 | -48.689 [-313.462, +47.131] | 17110 → 17170 |
| warm-batch 256 | 87641 → 87806 | 3143.394 → 3108.052 | +13.221 [-234.574, +245.490] | 18174 → 18098 |
| cold-batch 1 | 11999 → 12071 | 103.210 → 106.886 | +3.105 [-1.752, +6.598] | 17068 → 17068 |
| cold-batch 16 | 62993 → 62841 | 276.352 → 286.928 | +14.758 [-18.628, +26.350] | 17044 → 17122 |
| cold-batch 64 | 77695 → 76079 | 924.375 → 991.516 | +85.909 [+40.031, +197.057] | 17188 → 17242 |
| cold-batch 256 | 85261 → 84964 | 3112.712 → 3131.508 | +82.409 [-2674.988, +156.647] | 18372 → 18306 |
| dup-warm 16 | 63587 → 63290 | 270.248 → 273.738 | +3.555 [-5.699, +10.916] | 16894 → 16838 |
| dup-warm 32 | 70313 → 70204 | 474.392 → 476.584 | +1.503 [-0.571, +138.728] | 16828 → 16894 |
| dup-cold 16 | 61161 → 60675 | 288.661 → 287.950 | +3.926 [-85.799, +61.413] | 16948 → 16950 |
| dup-cold 32 | 69031 → 68666 | 494.226 → 501.301 | +2.198 [-10.436, +29.824] | 16890 → 17068 |

**Why we repeated cold-64:** the first run's p95 was its **largest** of only 12 public batch calls per process. It rose from 924.375 to 991.516 µs; all six paired differences were worse, with median +85.909 µs (range +40.031 to +197.057). That signal is retained above rather than discarded. Batch quantiles describe complete calls, not the individual GETs within each batch.

### Higher-resolution cold-64 check

The [supplemental job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52215250219/job/161468255886) rebuilt the **same two uninstrumented revisions**. It predeclared cold-64 batch p95 as the primary comparison and +5% as its material-change threshold; duplicate-cold-32 and warm-64 were controls. Each topology ran 12 alternating fresh-process pairs with **512 public calls per process**; topology order rotated. Every cold call used a fresh poller. All 12 pairs are retained, without pooling the calls across processes or discarding outliers.

| Topology | Metric | Baseline median | Candidate median | Paired candidate/baseline median [min, max] |
| --- | --- | ---: | ---: | ---: |
| cold-batch64 | Batch p50 (µs) | 771.94 | 773.72 | 1.0000 [0.9836, 1.0397] |
| cold-batch64 | Batch p95 (µs) | 849.77 | 850.91 | 0.9982 [0.9753, 1.0062] |
| cold-batch64 | Batch p99 (µs) | 881.70 | 879.93 | 0.9994 [0.9073, 1.0233] |
| cold-batch64 | Targets/s | 83789.32 | 82728.45 | 1.0030 [0.9764, 1.0195] |
| cold-batch64 | Client peak RSS (KiB) | 17926 | 17910 | 0.9992 [0.9326, 1.0054] |
| dup-cold32 | Batch p50 (µs) | 387.16 | 386.30 | 0.9954 [0.9872, 1.0103] |
| dup-cold32 | Batch p95 (µs) | 417.96 | 418.12 | 0.9984 [0.9791, 1.0111] |
| dup-cold32 | Batch p99 (µs) | 431.91 | 432.82 | 0.9978 [0.9290, 1.0453] |
| dup-cold32 | Targets/s | 82301.13 | 82472.38 | 1.0035 [0.9764, 1.0234] |
| dup-cold32 | Client peak RSS (KiB) | 17588 | 17610 | 1.0025 [0.9760, 1.0112] |
| warm-batch64 | Batch p50 (µs) | 667.24 | 664.38 | 0.9943 [0.9891, 1.0047] |
| warm-batch64 | Batch p95 (µs) | 700.61 | 698.51 | 0.9946 [0.9857, 1.1213] |
| warm-batch64 | Batch p99 (µs) | 715.33 | 717.40 | 0.9987 [0.9674, 2.2738] |
| warm-batch64 | Targets/s | 95638.85 | 96211.71 | 1.0054 [0.9576, 1.0096] |
| warm-batch64 | Client peak RSS (KiB) | 17662 | 17708 | 1.0003 [0.9905, 1.0123] |

Each revision completed **18,432 batch calls** and validated **983,040 targets**. The fixture counted 983,040 requests and 983,040 responses per revision, with zero invalid packets, errors or timeouts. These uninstrumented binaries did **not** expose internal queue-drop counters; matched wire counts are not that telemetry.

The original cold-64 p95 slowdown did not reproduce in the higher-resolution run: the largest paired ratio was **1.0062**, below the prespecified 1.05 threshold. This is evidence for retaining the allocation change on this fixture, **not** a statistical equivalence or deployment-wide non-regression claim. In warm-64 pair 9, candidate p95 was **1.1213×** and p99 **2.2738×** baseline. The cause is unknown; the median warm-64 p99 ratio was 0.9987. RSS and throughput varied in both directions. The allocation saving does not imply a latency speedup.

### Behavior controls and reproduction

Both uninstrumented arms passed the permanent binding regression: two real loopback ports, duplicate keys and reversed results, community isolation (expected timeout), invalid OID recovery, and closing twice. Both instrumented arms retained a single winning session on a concurrent same-key batch. The 4,096-key boundary used **4,094 synthetic aliases and two real cached managers**, not 4,096 live endpoints. Over-cap ephemeral requests drained after success and error, cached entries remained usable, and after close the observed cache entries, registrations and drops were all zero.

Reproduce the historical harness from two **separate clean Linux checkouts** with the pinned toolchain above, Bash, taskset and at least two available CPUs. For each command use a **new empty** `RUNNER_TEMP`, with `GITHUB_WORKSPACE` set to that checkout's absolute path; the scripts create worktrees, environments and output there. The measured revisions are constant:

```sh
export BASE=b389ea567fb62de2e6ac049a2456ae233a3b76e8
export CAND=fe66ee631ba502150b0ff9d50998de20338ccc9d
# In a checkout detached at $CAND, with its parent available:
bash .github/bench/c35/run.sh
# In a separate checkout detached at 39fb32a11dd8ed797002b33c2fe39c672e421f04, with its two parents available:
bash .github/bench/c35/supplement.sh
```

- [Initial harness and commands](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/fe66ee631ba502150b0ff9d50998de20338ccc9d/.github/bench/c35/run.sh) · [Raw process rows, paired CSV, cap checks, environment and binary/source hashes](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52208121063/artifacts/18016120111); artifact SHA-256 `c932fbca7b0627db4ebc8fee91c9166a686c5e3cfdc4b79e185d9a2518c5e75d`.
- [Supplemental harness and commands](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/39fb32a11dd8ed797002b33c2fe39c672e421f04/.github/bench/c35/supplement.sh) · [Raw call timings, wire counts, process rows, environment and binary/source hashes](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52215250219/artifacts/18018162128); artifact SHA-256 `fd723c12447e87193d84d3ac75b2717fd0a2d554aa6c51f337f01d9226f53d54`.

Both Actions artifacts have **30-day retention**. The pinned scripts, job references and tables above remain the reproduction record. The measurement-only workflow and probe are not part of the shipping binding or ordinary CI.

## Python varbind formatting: reuse the name buffer for OID and IPv4 values

A batch already formats each varbind name into a Rust `String`. Once Python owns the name, the binding can reuse that same buffer to format an OID or IPv4 **value** instead of allocating a new temporary string. Scalar conversion is unchanged. On a public `decode_v2c` call with 1,000 text-valued rows this removed **one Rust allocation per row** (1,763 → 763) and reduced reallocations from 925 to 259. With 1,000 mixed rows it removed 318 allocations (732 → 414). With no OID/IP values the four allocator metrics were identical at every size. This measures batch conversion, not an end-to-end poll, a faster BER decoder or a change to the OID's inline layout.

**What was compared.** [Harness-only baseline](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/0ddc2e469388b989e150829bac579858ec5e1964) vs. [measured candidate](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/a135a688616a518fc483212eef79de0d7de5be94), same lockfiles, CPython 3.12.11, release binding, rustc 1.101.0. [The paired job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52237745366/job/161539893097) built four distinct binaries: uninstrumented and Rust-allocation-metered for each revision. On the same Linux runner it alternated baseline/candidate order over six independent process pairs for each of three panels × four sizes, with one fixed allowed CPU and `PYTHONHASHSEED=0`. Each of the **288 fresh process records** covered one revision, cell and mode. All timing processes ran 32 warm-ups and then 1,024 calls (1/25 rows) or 512 calls (100/1,000 rows). Fixtures and checks were outside timing. Rows/s includes destroying the returned objects and timing-loop overhead; call latency excludes dropping the returned dict. RSS is the peak of the whole timing process in KiB, not incremental batch memory. Allocation processes used 32 calibrated windows per cell. They count Rust alloc/alloc_zeroed and realloc requests, **not** CPython allocations, resident bytes, or retained capacity. Realloc bytes are requested new sizes, not bytes copied; do not sum them with alloc bytes as a memory saving.

**Why keep it.** For text/1,000, throughput rose from 1.606M to 1.662M rows/s; the paired median was **+3.27%** [ +2.19%, +4.69% ]. For mixed/1,000 the paired median was **+1.17%** [ −0.02%, +2.28% ]; no-text/1,000 was **−0.56%** [ −1.48%, +0.32% ]. The case for this change is the repeatable allocation reduction. Tail latency varied: mixed/1,000 p95 ranged up to **+12.99%**, p99 up to **+55.45%**; no-text/100 p95 ranged from **−15.83% to +16.27%**, and no-text/1 p99 reached **+56.42%**. No blanket throughput, tail-latency or RSS improvement follows. Text/1 and mixed/1 are two sets of timings on **the same payload and typed result**, not two independent fixture behaviors.

**Per-batch Rust allocation requests** (baseline → candidate; B = requested bytes). The six pairs had the same per-metric relative change for each allocation cell. Divide counts and requested sizes by the row count for per-row values.

| Values/rows | Rust allocs | Alloc B | Reallocs | Realloc B | Allocs/row |
| --- | --- | --- | --- | --- | --- |
| text/1 | 8 → 7 | 905 → 851 | 4 → 3 | 376 → 268 | 8.000 → 7.000 |
| text/25 | 50 → 25 | 6817 → 6379 | 26 → 9 | 1456 → 692 | 2.000 → 1.000 |
| text/100 | 182 → 82 | 27958 → 26346 | 94 → 28 | 4780 → 2032 | 1.820 → 0.820 |
| text/1000 | 1763 → 763 | 275176 → 259164 | 925 → 259 | 45688 → 18340 | 1.763 → 0.763 |
| mixed/1 | 8 → 7 | 905 → 851 | 4 → 3 | 376 → 268 | 8.000 → 7.000 |
| mixed/25 | 25 → 17 | 4797 → 4639 | 11 → 6 | 748 → 476 | 1.000 → 0.680 |
| mixed/100 | 81 → 49 | 20132 → 19590 | 38 → 17 | 2168 → 1240 | 0.810 → 0.490 |
| mixed/1000 | 732 → 414 | 194157 → 189069 | 357 → 145 | 18824 → 10132 | 0.732 → 0.414 |
| no-text/1 | 6 → 6 | 382 → 382 | 2 → 2 | 196 → 196 | 6.000 → 6.000 |
| no-text/25 | 11 → 11 | 3679 → 3679 | 4 → 4 | 332 → 332 | 0.440 → 0.440 |
| no-text/100 | 31 → 31 | 16044 → 16044 | 11 → 11 | 808 → 808 | 0.310 → 0.310 |
| no-text/1000 | 250 → 250 | 156495 → 156495 | 92 → 92 | 6316 → 6316 | 0.250 → 0.250 |

<details>
<summary>All 12 throughput, RSS and call-latency comparisons</summary>

Before → after are medians across processes on each revision. Relative changes are medians of the six **within-pair** percentages, not ratios of the two summary medians. Brackets are the minimum and maximum observed pairwise percentages, not confidence intervals. Higher rows/s is better; lower latency is better.

| Values/rows | Rows/s (thousands) | Paired throughput Δ [min, max] | Peak RSS (KiB) | Paired RSS Δ [min, max] |
| --- | --- | --- | --- | --- |
| text/1 | 364.13 → 369.23 | +1.05% [-3.00, +4.31] | 31772 → 31594 | -0.48% [-0.67, -0.40] |
| text/25 | 1441.91 → 1486.51 | +3.22% [+2.12, +5.13] | 31638 → 31636 | +0.02% [-0.39, +0.11] |
| text/100 | 1593.62 → 1649.53 | +3.91% [+2.48, +5.51] | 31822 → 31710 | -0.48% [-0.87, +0.46] |
| text/1000 | 1605.92 → 1662.03 | +3.27% [+2.19, +4.69] | 32346 → 32232 | -0.40% [-0.80, -0.11] |
| mixed/1 | 365.18 → 373.76 | +2.42% [+1.52, +5.43] | 31660 → 31586 | -0.30% [-0.76, +0.29] |
| mixed/25 | 1793.61 → 1836.58 | +2.48% [+1.83, +3.28] | 31710 → 31578 | -0.39% [-0.83, +0.14] |
| mixed/100 | 2030.12 → 2064.45 | +1.69% [+0.70, +2.63] | 31780 → 31662 | -0.36% [-1.09, +0.53] |
| mixed/1000 | 2096.71 → 2121.88 | +1.17% [-0.02, +2.28] | 32280 → 32146 | -0.40% [-0.92, +0.09] |
| no-text/1 | 477.53 → 478.44 | +0.76% [-4.30, +2.61] | 31642 → 31618 | -0.05% [-0.40, +0.04] |
| no-text/25 | 2152.22 → 2146.67 | -0.39% [-2.51, +0.27] | 31648 → 31554 | -0.36% [-0.84, +0.04] |
| no-text/100 | 2407.38 → 2396.74 | -0.40% [-1.16, +1.20] | 31704 → 31770 | +0.30% [-0.50, +0.68] |
| no-text/1000 | 2499.15 → 2481.70 | -0.56% [-1.48, +0.32] | 32126 → 32158 | -0.01% [-0.31, +0.51] |

| Values/rows | p50 µs; paired Δ [min, max] | p95 µs; paired Δ [min, max] | p99 µs; paired Δ [min, max] |
| --- | --- | --- | --- |
| text/1 | 2.229 → 2.184; -1.77% [-4.81, -0.86] | 2.420 → 2.384; -1.47% [-4.83, +0.00] | 2.690 → 2.650; +1.35% [-15.76, +42.48] |
| text/25 | 15.839 → 15.239; -3.43% [-4.52, -3.10] | 16.055 → 15.554; -3.09% [-5.00, -2.06] | 24.175 → 23.625; -1.76% [-5.82, +14.53] |
| text/100 | 57.689 → 55.795; -3.31% [-3.82, -2.94] | 66.254 → 63.840; -3.64% [-9.65, -2.80] | 74.836 → 68.829; -11.73% [-35.82, +6.06] |
| text/1000 | 584.189 → 565.394; -3.15% [-5.01, -2.56] | 603.952 → 583.759; -2.99% [-4.62, -2.47] | 631.980 → 617.688; -1.33% [-9.93, +5.15] |
| mixed/1 | 2.224 → 2.174; -2.03% [-3.54, -0.45] | 2.420 → 2.359; -2.09% [-3.29, -1.23] | 2.741 → 2.595; -4.92% [-22.94, -1.89] |
| mixed/25 | 12.479 → 12.123; -3.04% [-3.42, -2.03] | 12.634 → 12.293; -2.77% [-3.57, -0.96] | 20.463 → 20.123; -1.40% [-3.36, +10.25] |
| mixed/100 | 44.478 → 43.657; -1.74% [-2.49, -1.29] | 51.983 → 49.017; -4.86% [-11.20, +2.93] | 54.197 → 53.020; -1.90% [-19.78, +2.72] |
| mixed/1000 | 437.258 → 429.418; -1.79% [-2.40, -0.75] | 454.751 → 447.368; -1.16% [-2.59, +12.99] | 471.137 → 470.966; +0.40% [-6.13, +55.45] |
| no-text/1 | 1.628 → 1.633; +0.68% [-1.22, +3.14] | 1.794 → 1.823; +1.09% [-1.65, +5.55] | 2.009 → 1.994; +0.32% [-33.67, +56.42] |
| no-text/25 | 10.164 → 10.209; +0.44% [-0.21, +3.46] | 10.274 → 10.360; +0.59% [-0.11, +3.31] | 18.029 → 18.179; -0.28% [-20.99, +2.52] |
| no-text/100 | 36.854 → 37.050; +0.48% [-0.08, +0.65] | 38.828 → 38.643; -0.47% [-15.83, +16.27] | 46.468 → 46.708; +1.01% [-24.56, +15.04] |
| no-text/1000 | 359.202 → 361.776; +0.80% [+0.00, +1.14] | 376.553 → 379.845; +0.28% [-0.80, +2.05] | 398.114 → 405.949; +1.67% [-8.76, +4.97] |

</details>

<details>
<summary>Payload identity, typed-result parity and reproduction</summary>

All four binary arms saw identical packet bytes and typed varbind sequences per cell. The digest covers ordered names, Python type names and value representations; separate assertions check packet metadata, types, values, duplicate names and sentinel behavior. The retained [independent BER fixture and binding regression](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/a135a688616a518fc483212eef79de0d7de5be94/crates/trishul-snmp-py/tests/test_decode_formatting.py) includes scratch growth past 64 bytes, long-to-short names/values, saved results checked after a later call, all supported fixture value types and out-of-range counter rejection. **22 binding tests passed on each uninstrumented release build**; both revisions also passed the pre-existing Rust `decode_unsigned_fast_path_and_9_byte_edge_cases` test. No new unsigned decoder or OID layout change is represented here.

| Values/rows | Wire bytes | Wire SHA-256 | Typed varbind result SHA-256 |
| --- | --- | --- | --- |
| text/1 | 116 | `ae4a093afec359ba7adae8608c5026259dbeff9586780336052e9329181c6b9a` | `2ae83f32a86164b226b1b171f02e88a8b167b9da8a899a048f4b934cd3796aea` |
| text/25 | 774 | `788c1de0372ae10102def261139d403ec389e32aa4ebdea7635092ea72f6aada` | `b8e8e25805b82c263a66dcaa34db5fd5e1011148547cb6f1f3798c175a640fa1` |
| text/100 | 2811 | `08848aec59d2f180e7cafe6bb58cb7516c064d8728ddbe351dab75e768bdf7f6` | `34c3ba5e17536287600b7d1a3e0603d3893f255db3a0ab9b72c3bcad5676b55c` |
| text/1000 | 27441 | `8a54dbaec4c48f2eecd6956b06126a3c2ff2289de4da3f61ea50ddd5c73f5a9a` | `5b59d4b19fb28bf37200073d63792fe5abe4dabc936a47da40801bbfbc0f6835` |
| mixed/1 | 116 | `ae4a093afec359ba7adae8608c5026259dbeff9586780336052e9329181c6b9a` | `2ae83f32a86164b226b1b171f02e88a8b167b9da8a899a048f4b934cd3796aea` |
| mixed/25 | 639 | `4f8e555cefe33b265f3775812b354657d9c105461b33a3a79aab5056cd0a8957` | `2e8f79036be3af24632680cf558b0ec12523bff8adf6c849daf215fe2b8f3b6d` |
| mixed/100 | 2307 | `a52057ae45632700fd6ffb875c448320d3262d24a0f1a37a84d724b133448c4e` | `6ac62cf07d83fc1bbcb511dbb77932b43f4f61167afce4aeffad74351c8ba1ad` |
| mixed/1000 | 22204 | `ba2d8188e13e8f1598b1414400a9756352e3cd5b470f5b28c30c7b42d298a2c3` | `0ab2d4812ec2d0420084fbfdec7401c8aee4655c526fa781d3e4444fadd2e97b` |
| no-text/1 | 74 | `087387b7d6947c86b1d01b8ddcebe5df8c6c260e3bdd78d6237554e0afb20109` | `ae2e611813bf43dea2212d7c4340afe63ca501da08dd1af08743068f5f484169` |
| no-text/25 | 551 | `ecdce5da8fbedbd68e03b999ce04cf3c6a6487693978a66db9ebc69698054f02` | `a262be48c47aeef552001a9797e0eca2f8fdd7b45e86762d79e4af946cadb589` |
| no-text/100 | 2045 | `4ffb9dab62b3844bf8283f0abc32697a81a9e12dee892db26e61d842e8c7e703` | `984fbdc122650717f6c1a6f2024c12898bab636040b49d92c27e46a3633227b2` |
| no-text/1000 | 19766 | `18ba147090c419664c7a5668afee33106c9ea7b7f3f9c53a1bd882f880b95204` | `f1f060d5363b6da1e6ac9b4242e43b8e521fed33f4b08bd3228aa82ee62c9742` |

Historical [workflow](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/a135a688616a518fc483212eef79de0d7de5be94/.github/workflows/stage-c37-format.yml), [driver/build commands and probes](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/a135a688616a518fc483212eef79de0d7de5be94/.github/bench/c37-format), [paired job output](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52237745366/job/161539893097), and [raw artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52237745366/artifacts/18027480524) (30-day retention). The artifact includes per-call samples, raw allocation windows and source/binary hashes. Raw JSONL SHA-256: `012cdca011cf9cd4f8a6def0127bb7f43b7469b3311a95e810d4498315c82a37`; uploaded archive SHA-256: `f892cfad46774aa1f2404e36e5b1c70ce22711ca63bbe255557b80398ddbf690`. The gated measurement workflow and Rust allocator overlay are not shipped or part of normal CI.

</details>

## OID inline layout: retain 12 arcs

**Decision for [#37](https://github.com/tosumitdhaka/trishul-snmp-rust/issues/37): keep 12 inline arcs and the existing size guards.** Raising inline capacity to 14 failed the stock release build on x86-64 (`E0080`, `size_of::<Oid>() <= 56`). The 14-arc layout avoids the spill when cloning 13- and 14-arc names, but also enlarges *every* varbind. The figures below describe an excluded diagnostic build, not a shipping speedup. The Python formatting result above is independent of this decision.

| x86-64 release layout | Shipping 12 | Diagnostic 14 |
| --- | ---: | ---: |
| `Oid` | 56 B | 64 B |
| `SnmpValue` | 32 B | 32 B |
| `VarBind` | 96 B | 104 B |
| Requested heap bytes per clone (12 / 13 / 14 / 32 arcs) | 0 / 52 / 56 / 128 | 0 / 0 / 0 / 128 |

Only the OID bound failed: at 104 B the larger varbind still meets its own limit. The comparison build inverted **only the already-failed assertion** in a detached copy to observe the costs. Neither the stock assertions nor the OID representation or BER implementation in the shipping tree changed.

### Which workloads benefit, and which pay?

Each 13/14-arc clone saved one allocation in the diagnostic build. At 2, 9 and 12 arcs neither layout allocated; at 32 and 128 both spilled. In the synthetic mixed-length fixture the mean fell from 0.56 to 0.06 allocation calls per clone. A separate fixture weighted by 122 distinct OID literals in the [NUT APC driver](https://github.com/networkupstools/nut/blob/ef4de71aeb48f2f63ae06498ad6a6f2679ec6a3f/drivers/apc-mib.c) (4 at length 13, 61 at 14, 9 at 16, 48 at 18) went from 1 to 0.4672. Those are schema lengths, **not** observed polling frequencies. No live device was polled.

In each dense test a fresh process retained 250,000 integer-valued varbinds. Pre-reserved vector storage rose from 24,000,000 to 26,000,000 bytes in **every** cohort (+8.33%). Resident memory also includes separate OID allocations, which explains why it did not always rise.

| OID fixture | Retained process RSS, 12 → 14 (KiB; median by arm) | Paired RSS change, median [min, max] |
| --- | ---: | ---: |
| Short (9 arcs) | 26,480 → 28,376 | +7.32% [+6.77%, +7.45%] |
| Synthetic mix | 37,454 → 31,616 | -15.59% [-15.84%, -15.46%] |
| APC schema lengths | 43,956 → 37,592 | -14.49% [-14.67%, -14.17%] |
| Only 13/14 arcs | 42,062 → 28,474 | -32.34% [-32.50%, -32.26%] |

The 200-row loopback fixture returned the same ordered rows. Counts below are per **untimed** preflight (same number of requests and responses); latencies cover a **complete traversal**, not individual requests. Each process timed 32 traversals. Percentages are median within-pair changes, not ratios of rounded columns.

| OID fixture and traversal | Request/response pairs | p50 ms, 12 → 14 (paired Δ) | p95 ms, 12 → 14 (paired Δ) |
| --- | ---: | ---: | ---: |
| short; GETBULK | 9 | 0.296 → 0.295 (-0.41%) | 0.311 → 0.312 (-0.49%) |
| short; GETNEXT | 201 | 5.648 → 5.679 (+0.66%) | 7.587 → 7.682 (+1.45%) |
| heavy; GETBULK | 9 | 0.309 → 0.298 (-3.80%) | 0.324 → 0.312 (-4.24%) |
| heavy; GETNEXT | 201 | 5.704 → 5.667 (-0.56%) | 5.805 → 5.742 (-0.63%) |

One short GETNEXT pair had a **17.79% higher p95**; the 13/14-heavy GETBULK improvement does not imply a general latency win. These tests used an in-process loopback responder, not a fleet.

<details>
<summary>Microbenchmarks, controls and reproduction</summary>

Median paired change in time per operation (negative means faster in the diagnostic 14 arm):

| Operation | 12 arcs | 13 arcs | 14 arcs | Synthetic mix | APC lengths |
| --- | ---: | ---: | ---: | ---: | ---: |
| `from_arcs` | -4.84% | +7.20% | -8.55% | -2.03% | -1.02% |
| `clone` | -50.73% | -71.21% | -71.44% | -47.74% | -41.36% |
| `hash` | +1.42% | +2.83% | +2.29% | -8.34% | +2.94% |
| `parse` | +8.69% | -8.36% | -11.77% | -1.54% | -11.85% |
| `decode_v2c` | +1.40% | -1.46% | -3.68% | -1.75% | -6.60% |

The 5,000-node MIB fixture also exercised exact lookup, prefix hits and misses. Median paired times changed +0.98% for exact lookup, +1.12% for the standard prefix case and -10.41% for the 128-arc miss. Allocation savings on a clone are not a proxy for construction, parsing, lookup or end-to-end time.

The [corrected job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52273550765/job/161656161848) ran six alternating AB/BA pairs on one x86-64 Linux host with Rust 1.101.0 and separate release timing/counting executables. Stock checks and diagnostic builds used isolated target directories. Each executable proved its own 12/13/14/32 boundary behavior and structure sizes before sampling; the counting binaries also proved the expected clone spill behavior. Sources, build manifests, compiled core hashes, binary hashes, host/affinity and raw samples are recorded in the [30-day artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52273550765/artifacts/18041537953). [Exact driver and probes](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/027beca489647f6b169ddb8cf2370407f20c7a7f/.github/bench/c37-layout); [workflow](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/027beca489647f6b169ddb8cf2370407f20c7a7f/.github/workflows/stage-c37-layout.yml). The temporary probes and workflow are not part of normal CI. Raw JSONL (1,634 records) SHA-256: `cfafdcfef9fbc6603c087dcdb7c4a3becdee76d350fc7d0098ac1476e0d68fd8`; summary SHA-256: `bc43e86c0cd65833d554357c5c485f48e80e03d37e1cbb2745a5b21f33c22088`; uploaded archive SHA-256: `586d10e1f1530f8fa08ebe8fae616330f61ac0d177dac6f534b4450242862a7e`.

Two earlier runs are **excluded**, not pooled: the [first job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52254670704/job/161593839009) ([artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52254670704/artifacts/18033866368)) used shared build output and did not run distinct treatments; the [second job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52263978521/job/161624447765) ([artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52263978521/artifacts/18035189458)) stopped in the log verifier before completing the 14-arc comparison.

</details>
