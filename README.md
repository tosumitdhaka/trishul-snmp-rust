<div align="center">

# trishul-snmp-rust

**Pure-Rust, zero-unsafe SNMPv1/v2c/v3 async toolkit, `tsnmp` CLI, and PyO3 Python bindings.**

[![crates.io trishul-snmp](https://img.shields.io/crates/v/trishul-snmp?style=flat&label=crates.io%20trishul-snmp&color=E8792A)](https://crates.io/crates/trishul-snmp)
[![crates.io tsnmp](https://img.shields.io/crates/v/tsnmp?style=flat&label=crates.io%20tsnmp&color=E8792A)](https://crates.io/crates/tsnmp)
[![docs.rs](https://img.shields.io/docsrs/trishul-snmp?style=flat&color=2563EB)](https://docs.rs/trishul-snmp)
[![CI](https://img.shields.io/github/actions/workflow/status/tosumitdhaka/trishul-snmp-rust/ci.yml?branch=main&style=flat)](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/tosumitdhaka/trishul-snmp-rust?style=flat&color=16A34A)](LICENSE)
<br>
[![crates.io downloads](https://img.shields.io/crates/d/trishul-snmp?style=flat&label=crates%20downloads&color=0EA5E9)](https://crates.io/crates/trishul-snmp)
[![PyPI (PyO3)](https://img.shields.io/pypi/v/trishul-snmp-rust?style=flat&label=PyPI%20%28PyO3%29&color=2563EB)](https://pypi.org/project/trishul-snmp-rust/)
[![PyPI Monthly Downloads](https://img.shields.io/pypi/dm/trishul-snmp-rust?style=flat&label=PyPI%20monthly&color=0EA5E9)](https://pypistats.org/packages/trishul-snmp-rust)
[![GitHub Stars](https://img.shields.io/github/stars/tosumitdhaka/trishul-snmp-rust?style=flat&logo=github&color=F59E0B)](https://github.com/tosumitdhaka/trishul-snmp-rust/stargazers)

**`#![forbid(unsafe_code)]`** · **19×–77× faster** than `pysnmp` (**157.6k req/s** native / **89.4k req/s** PyO3) · **~1 ms** CLI cold start · **Rust + PyO3**

[Quickstart](#quickstart) · [Benchmarks](#performance-pysnmp-7132--100-baseline) · [CLI](#cli-tsnmp) · [Python Bindings](#python-bindings-trishul-snmp-rust) · [Docs](#documentation) · [Python Edition](https://github.com/tosumitdhaka/trishul-snmp)

<sub>Part of the <a href="https://www.trishul-dev.com">Trishul Ecosystem</a> · Live stats: <a href="https://crates.io/crates/trishul-snmp">crates.io</a> · <a href="https://pypistats.org/packages/trishul-snmp-rust">PyPI Stats</a> · <a href="https://docs.rs/trishul-snmp">docs.rs</a></sub>

</div>

A high-performance, pure-Rust SNMPv1, SNMPv2c, and SNMPv3 (USM) toolkit — async manager, notifier, notification listener, read-only responder, `tsnmp` CLI, and `trishul-snmp-rust` PyO3 Python bindings.

- **Zero `unsafe` in production**: `#![forbid(unsafe_code)]` across library, CLI, and Python bindings, with strict bounded BER decoding and `Zeroizing` key material.
- **Full SNMPv1 / v2c / v3 (USM)**: MD5, SHA-1, and SHA-2 (SHA-224/256/384/512) auth; AES-128/192/256-CFB and 3DES-EDE privacy; RFC 3413 proxy polling (`-E` / `context_engine_id`); automatic engine discovery, `Manager::rediscover_engine()`, and bounded shared `UsmKeyCache` + `EngineCache`.
- **Zero-copy BER & inline OIDs**: Single-buffer reverse `BerWriter`, zero-copy `BerReader`, 12-arc inline `Oid` + `oid!` macro, and boxed MIB enrichment (`VarBind`: `344 B` → `96 B`, **-72.1%**).
- **Async Tokio multiplexing & resilience**: High-concurrency `Manager`, shared-socket `SharedUdpTransport` (`Manager::connect_*_shared`), prebound `UdpClient::from_socket`, configurable `RetryPolicy`, automatic `tooBig` batch splitting, and cycle-protected `WalkOptions::allow_non_increasing`.
- **MIB enrichment, CLI & Python**: Compiled-JSON MIB resolution (`trishul-smi` / `tsmi`) with enums, `BITS`, `UNITS`, and RFC 2579 `DISPLAY-HINT` rendering; standalone `tsnmp` CLI (`~1 ms` cold start); GIL-releasing `trishul-snmp-rust` Python wheels (`abi3-py310`).

## Performance (`pysnmp 7.1.32 = 1.00×` Baseline)

Measured apples-to-apples on the same Linux `x86_64` 2-vCPU host (`CPython 3.11.2`, `rustc 1.100.1`) over `127.0.0.1` UDP loopback against a 301-OID `SnmpResponder` (medians across 5–7 rounds; 15 subprocess runs for cold startup; `v0.2.3` further improves loopback GET/bulkwalk/shared-socket throughput by **+6% to +20.7%** — see [`docs/benchmarks.md`](docs/benchmarks.md)):

| Workload | `pysnmp 7.1.32` (1.00×) | `trishul-snmp` Py `v0.7.2` | `trishul-snmp-rust` `v0.1.1` | **`trishul-snmp-rust` `v0.2.0` (Native)** | **`trishul-snmp-rust` `v0.2.0` (PyO3)** |
|---|---:|---:|---:|---:|---:|
| **500 seq v2c `GET`** | 2,212 req/s (p50 449.6 µs, **1.00×**) | 12,817 req/s (p50 74.0 µs, **5.79×**) | 29,104 req/s (p50 33.4 µs, **13.16×**) | **42,447 req/s** (p50 23.0 µs, **19.19×**) | 29,250 req/s\* (p50 33.0 µs, **13.22×**) |
| **32 × 20 conc v2c `GET`** (640 total) | 2,272 req/s (p50 14.05 ms, **1.00×**) | 14,398 req/s (p50 2.20 ms, **6.34×**) | 79,655 req/s (p50 374.9 µs, **35.06×**) | **157,559 req/s** (p50 185.8 µs, **69.35×**) | 89,390 req/s\* (p50 354.3 µs, **39.34×**) |
| **200-OID v2c `walk`** (`GetNext`) | 153.92 ms (**1.00×**) | 34.00 ms (**4.53×**) | 7.58 ms (**20.32×**) | **5.37 ms** (**28.69×**) | 5.97 ms (**25.80×**) |
| **200-OID v2c `bulkwalk`** (`-Cr25`) | 20.78 ms (**1.00×**) | 3.26 ms (**6.37×**) | 530.7 µs (**39.15×**) | **270.5 µs** (**76.81×**) | 423.4 µs (**49.07×**) |
| **Cold startup / import** | 104.06 ms (**1.00×**) | 18.31 ms lazy (**5.68×**) / 84.78 ms `V2cManager` (**1.23×**) | 1.08 ms `version` (**96.35×**) / 1.16 ms `--help` (**89.71×**) | **0.99 ms** `version` (**105.11×**) / **1.01 ms** `--help` (**103.03×**) | 11.26 ms `import` (**9.24×**) |

*\*Cross-process against the same external `SnmpResponder`; against an in-process responder, PyO3 reaches **37,722 req/s** (p50 `25.5 µs`, **17.05×**) sequential and **98,134 req/s** (p50 `298.5 µs`, **43.19×**) concurrent.*

See [`docs/benchmarks.md`](docs/benchmarks.md) for the complete benchmark suite — including `v0.2.3` optimization gains, `v0.2.0` vs `v0.1.1` latency and allocation deltas (`-99.8%` heap allocs on 25-VB encode), 16-target shared-socket fleet polling, responder and 5,000-object MIB workloads, PyO3 FFI microbenchmarks, and Criterion instructions.

## Quickstart

### Rust Library (`trishul-snmp`)

Add `trishul-snmp` to `Cargo.toml` (disable default features if you don't need the CLI):

```toml
[dependencies]
trishul-snmp = { version = "0.2", default-features = false, features = ["v3", "mib"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

```rust
use std::time::Duration;
use trishul_snmp::{
    AuthKey, AuthProtocol, Manager, PrivKey, PrivProtocol, RetryPolicy, UsmUser, V2cConfig,
    V3Config, WalkOptions, oid,
};

#[tokio::main]
async fn main() -> Result<(), trishul_snmp::Error> {
    // SNMPv2c GET, single-varbind get_one, and bulkwalk
    let cfg = V2cConfig::new("10.0.0.10", "public")
        .with_port(161)
        .with_timeout(Duration::from_secs(2))
        .with_retry_policy(RetryPolicy::exponential(
            Duration::from_millis(100),
            Duration::from_secs(2),
        ));
    let mgr = Manager::connect_v2c(cfg).await?;

    let sys_descr = mgr.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await?;
    println!("{} = {}", sys_descr.oid, sys_descr.value);

    let rows = mgr.walk(oid!(1, 3, 6, 1, 2, 1, 1), WalkOptions::default()).await?;
    println!("walked {} varbinds", rows.len());

    // SNMPv3 USM (authPriv: SHA-256 + AES-128)
    let user = UsmUser::new(
        "monitor".to_string(),
        AuthProtocol::Sha256,
        AuthKey::passphrase(b"authpassphrase".to_vec()),
        PrivProtocol::Aes128,
        PrivKey::passphrase(b"privpassphrase".to_vec()),
    )?;
    let v3 = Manager::connect_v3(V3Config::new("10.0.0.10", user)).await?;
    let uptime = v3.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await?;
    println!("sysUpTime = {}", uptime.value);
    Ok(())
}
```

See [`docs/guide.md`](docs/guide.md) for fleet polling (`SharedUdpTransport`, `EngineCache`, `UsmKeyCache`), prebound sockets (`UdpClient::from_socket`), proxy polling, `DISPLAY-HINT`, and `tracing`, and [`examples/`](examples/) for runnable examples (`get.rs`, `walk.rs`, `listen.rs`, `v3_get.rs`, `mib_walk.rs`, `responder.rs`).

### CLI (`tsnmp`)

Install the standalone `tsnmp` binary from crates.io:

```bash
cargo install tsnmp
```

```bash
# Polling (v1 / v2c / v3 + RFC 3413 proxy -E)
tsnmp get --host 10.0.0.10 1.3.6.1.2.1.1.3.0
tsnmp get --host 10.0.0.10 --bundle ./IF-MIB.json IF-MIB::ifDescr.1
tsnmp get --host 10.0.0.10 --snmp-version 3 --username monitor \
  --auth-protocol sha256 --auth-key-env TSNMP_AUTH -E 80001f8801020304 1.3.6.1.2.1.1.3.0
tsnmp bulkwalk --host 10.0.0.10 --max-repetitions 25 --allow-non-increasing 1.3.6.1.2.1.2.2

# Notifications (v1 / v2c / v3 trap & inform send, listener, offline decode)
tsnmp trap --host 10.0.0.20 1.3.6.1.6.3.1.1.5.3
tsnmp inform --host 10.0.0.20 1.3.6.1.6.3.1.1.5.3
tsnmp listen --host 127.0.0.1 --port 9162 --count 1
tsnmp decode-notification --hex 302602010104067075626c6963...
tsnmp translate --bundle ./IF-MIB.json IF-MIB::ifDescr.1
```

Secrets passed via `--auth-key-env` / `--priv-key-env` are read from environment variables so credentials never appear in process arguments. Output defaults to `NAME = VALUE` (`--json` for structured JSON, `--numeric` for raw OIDs). Full reference: [`docs/cli.md`](docs/cli.md).

### Python Bindings (`trishul-snmp-rust`)

Install prebuilt ABI3 wheels (Python 3.10+) from PyPI:

```bash
pip install trishul-snmp-rust
```

```python
from trishul_snmp_rust import SharedPoller, V2cClient, V3Client

with V2cClient("10.0.0.10", port=161, community="public", timeout=2.0, retries=2) as client:
    oid, sys_descr = client.get("1.3.6.1.2.1.1.1.0")
    batch = client.get_many(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"])
    rows = client.bulkwalk("1.3.6.1.2.1.2.2", max_repetitions=25)

# Multi-target fleet polling over a single shared UDP socket
with SharedPoller(timeout=2.0, retries=2, max_concurrency=256) as poller:
    fleet = poller.poll_v2c([
        ("10.0.0.10", 161, "public", "1.3.6.1.2.1.1.5.0"),
        ("10.0.0.11", 161, "public", "1.3.6.1.2.1.1.5.0"),
    ])
```

Full Python API, SNMPv2 exception sentinels (`NoSuchObject`, `NoSuchInstance`, `EndOfMibView`), and codec helpers: [`crates/trishul-snmp-py/README.md`](crates/trishul-snmp-py/README.md).

## Feature Flags

| Feature | Default | Description |
|---|:-:|---|
| `default` | Yes | Enables `v3`, `mib`, and `cli`. Disable (`default-features = false`) for a minimal SNMPv1/v2c core with no crypto, JSON, or CLI dependencies. |
| `v3` | Yes | SNMPv3 USM authentication (MD5, SHA-1, SHA-224/256/384/512) and privacy (AES-128/192/256-CFB, 3DES-EDE), engine discovery, `UsmKeyCache`, and `EngineCache`. |
| `mib` | Yes | Compiled-JSON MIB bundle loader (`trishul-smi` schema ≤ 1.1), symbol/OID lookup, and enum/`BITS`/`UNITS`/`DISPLAY-HINT` enrichment. |
| `cli` | Yes | `clap`-based `tsnmp` binary target and JSON/text CLI formatters. |
| `serde` | No | `serde::Serialize` / `serde::Deserialize` derives on core SNMP types (`Oid`, `SnmpValue`, `VarBind`, `Pdu`, etc.). |
| `tracing` | No | Zero-cost-when-disabled structured `tracing` spans and diagnostic events on transport, USM, manager, listener, and responder paths. |

## Feature Surface & Non-Goals

| Area | Coverage |
|---|---|
| **Versions** | SNMPv1, v2c, v3-USM (auth: MD5, SHA-1, SHA-224/256/384/512; priv: AES-128/192/256-CFB, 3DES-EDE) |
| **Manager** | `get`, `get_one`, `get_next`, `get_bulk` (v1 transparent GETNEXT downgrade), automatic `tooBig` splitting, `walk`/`bulkwalk`/`walk_stream` (with opt-in `allow_non_increasing` cycle protection), `SharedUdpTransport` (`connect_*_shared`), `UdpClient::from_socket`, `RetryPolicy` |
| **SNMPv3** | Engine discovery, engine-time window adoption, `usmStatsNotInTimeWindows` recovery, `Manager::rediscover_engine()`, RFC 3413 `context_engine_id` (`-E`), bounded shared `UsmKeyCache` & `EngineCache` |
| **Notifications** | v1/v2c/v3 trap & inform send, unified `NotificationListener` with amortized-O(1) replay guard & 9-reason `DropCounts`, offline `decode_notification` |
| **Responder** | Read-only v1/v2c/v3 `SnmpResponder` (GET/GETNEXT/GETBULK, `noSuchObject`/`noSuchInstance`/`endOfMibView` synthesis, bounded GETBULK truncation, panic isolation) |
| **MIB** | Consumer of `trishul-smi` (`tsmi`) compiled-JSON bundles: symbol resolution, prefix/exact OID lookup, enums, `BITS`, `UNITS`, and RFC 2579 `DISPLAY-HINT` rendering |

**Non-goals (in `v0.2.x`)**: No SNMP `SET` manager operation (responder answers `readOnly` / `notWritable`), no DES-CBC privacy (fails fast on construction), no raw `.mib` parsing/compiling (owned by `trishul-smi`), no sync Rust API (async-only via Tokio), and no TLS/DTLS or FIPS mode. See [`docs/roadmap.md`](docs/roadmap.md) for planned `v0.3.0` work.

## Documentation

| Document | Contents |
|---|---|
| [`docs/guide.md`](docs/guide.md) | Practical Rust cookbook: `oid!`, fleet polling (`SharedUdpTransport`, `EngineCache`, `UsmKeyCache`), `UdpClient::from_socket`, `RetryPolicy`, `tooBig`, cycle-protected walks, proxy polling, `DISPLAY-HINT`, `tracing` |
| [`docs/cli.md`](docs/cli.md) | Complete `tsnmp` CLI reference (11 subcommands, flags including `-E` & `--allow-non-increasing`, exit codes, output modes) |
| [`docs/architecture.md`](docs/architecture.md) | `v0.2.3` workspace layout, zero-copy BER/OID/USM internals, concurrent demuxer, error taxonomy, and test seams |
| [`docs/benchmarks.md`](docs/benchmarks.md) | 5-way `pysnmp` baseline, `v0.2.3` optimization gains, `v0.2.0` vs `v0.1.1` alloc/latency tables, PyO3 FFI breakdown, and Criterion usage |
| [`docs/roadmap.md`](docs/roadmap.md) | Planned `v0.3.0` roadmap (`SET`, production responder, table index codec, TCP, optional FIPS) |
| [`docs/releasing.md`](docs/releasing.md) | Synchronized crates.io + PyPI + GitHub Release runbook |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

## Trishul SNMP Stack

| Project | Role |
|---|---|
| [`trishul-smi`](https://github.com/tosumitdhaka/trishul-smi) (`tsmi`) | SMIv1/SMIv2 MIB parser and compiler producing language-agnostic compiled-JSON bundles |
| [`trishul-snmp`](https://github.com/tosumitdhaka/trishul-snmp) | Pure-Python async SNMPv1/v2c/v3 library and CLI reference implementation |
| [`trishul-snmp-rust`](https://github.com/tosumitdhaka/trishul-snmp-rust) (`tsnmp`) | This repository — native Rust SNMP library, `tsnmp` CLI, and `trishul-snmp-rust` PyO3 Python bindings |
| [`trishul-snmp-suite`](https://github.com/tosumitdhaka/trishul-snmp-suite) | Full-stack SNMP workbench and network operations suite built on the Trishul stack |

## License

Licensed under the [MIT License](LICENSE).
