<div align="center">

# Trishul SNMP for Rust

**Poll devices, receive notifications or run a read-only SNMP responder with Tokio.**

[![crates.io trishul-snmp](https://img.shields.io/crates/v/trishul-snmp?style=flat&color=E8792A)](https://crates.io/crates/trishul-snmp)
[![PyPI bindings](https://img.shields.io/pypi/v/trishul-snmp-rust?style=flat&label=PyPI%20%28PyO3%29&color=2563EB)](https://pypi.org/project/trishul-snmp-rust/)
[![CI](https://img.shields.io/github/actions/workflow/status/tosumitdhaka/trishul-snmp-rust/ci.yml?branch=main&style=flat&label=CI)](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/tosumitdhaka/trishul-snmp-rust?style=flat&color=16A34A)](LICENSE)

[![crates.io downloads](https://img.shields.io/crates/d/trishul-snmp?style=flat&label=crates%20downloads&color=0EA5E9)](https://crates.io/crates/trishul-snmp)
[![GitHub Stars](https://img.shields.io/github/stars/tosumitdhaka/trishul-snmp-rust?style=flat&logo=github&color=F59E0B)](https://github.com/tosumitdhaka/trishul-snmp-rust/stargazers)

**[159,766 requests/s](docs/benchmarks.md)** · **32 × 20** native SNMPv2c GETs on loopback (Rust v0.2.3)

[Quick start](#quickstart) · [Local demo](#local-demo) · [Benchmarks](#benchmarks) · [Rust guide](docs/guide.md)

<sub>Part of the <a href="https://www.trishul-dev.com/">Trishul Ecosystem</a></sub>

</div>

The Rust library supports SNMPv1, v2c and v3 (USM). It reads compiled MIB bundles and does not perform SNMP `SET` operations. Use the `tsnmp` CLI for a quick check or call the same engine from Python through PyO3.

## Quickstart

Choose one interface. The Rust crate and the Python package have different names and release versions.

### CLI (`tsnmp`)

With Rust 1.88 or newer, install the [CLI crate](https://crates.io/crates/tsnmp) and check the version. No device is required.

```sh
cargo install tsnmp --version 0.2.3 --locked
tsnmp version
# 0.2.3
```

### Rust library (`trishul-snmp`)

Add these dependencies to your project's `Cargo.toml` (Rust 1.88+). This keeps SNMPv3 and compiled MIB support without pulling in the CLI.

```toml
[dependencies]
trishul-snmp = { version = "0.2.3", default-features = false, features = ["v3", "mib"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

For a minimal v1/v2c client, omit the `features` list and keep `default-features = false`. See [feature flags](#feature-flags).

### Python bindings (`trishul-snmp-rust`)

In a Python 3.10+ virtual environment, install the [PyPI release](https://pypi.org/project/trishul-snmp-rust/) and parse an object identifier offline:

```sh
python -m pip install trishul-snmp-rust==0.2.1
python -c "import trishul_snmp_rust as s; print(s.parse_oid('1.3.6.1.2.1.1.1.0'))"
# [1, 3, 6, 1, 2, 1, 1, 1, 0]
```

The [v0.2.1 bindings](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/v0.2.1/crates/trishul-snmp-py/README.md) support `V2cClient`, `V3Client` and `SharedPoller`. The [v0.2.3 source examples](crates/trishul-snmp-py/README.md) also use context managers, typed exception sentinels and `SharedPoller(max_concurrency=...)`. Those additions are not part of the 0.2.1 wheel.

Looking for the pure-Python library instead? See [`trishul-snmp` for Python](https://github.com/tosumitdhaka/trishul-snmp).

## Local demo

Read the same system description (`sysDescr.0`) from the CLI, Rust or Python. You don't need a router or a lab network.

From a checkout of this repository, start the [example responder](examples/responder.rs) in its own terminal:

```sh
cargo run --example responder
```

Wait for `Listening on 127.0.0.1:1161`. Leave it running while you try one of the clients below. The example uses the community `public` on loopback only. The returned description is `trishul-snmp example responder`.

**CLI** · In a second terminal:

```sh
tsnmp get --host 127.0.0.1 --port 1161 1.3.6.1.2.1.1.1.0
```

**Rust** · In the project you configured above, use this as `src/main.rs` and run `cargo run`:

```rust
use trishul_snmp::{Manager, V2cConfig, oid};

#[tokio::main]
async fn main() -> Result<(), trishul_snmp::Error> {
    let cfg = V2cConfig::new("127.0.0.1", "public").with_port(1161);
    let manager = Manager::connect_v2c(cfg).await?;
    let description = manager.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await?;
    println!("{} = {}", description.oid, description.value);
    Ok(())
}
```

**Python** · Use the virtual environment with the 0.2.1 wheel:

```python
from trishul_snmp_rust import V2cClient

client = V2cClient("127.0.0.1", port=1161, community="public")
oid, value = client.get("1.3.6.1.2.1.1.1.0")
print(oid, value.decode("ascii"))
```

Stop the responder with Ctrl+C. For the next step:

- [Rust guide](docs/guide.md): poll multiple targets through one socket, configure retries and load compiled JSON MIB bundles.
- [SNMPv3 example](examples/v3_get.rs): configure an authenticated client. For the CLI, use `--auth-key-env` and `--priv-key-env` to keep passphrases out of command arguments.
- [CLI reference](docs/cli.md): walk tables, translate names, send and receive notifications, decode saved notifications and select JSON or numeric output.

## Benchmarks

**Rust v0.2.3 vs v0.2.2.** In a UDP loopback test, v0.2.3 handled **159,766 requests/s** for concurrent SNMPv2c GETs (32 × 20), up **14.1%**. Polling multiple targets on a shared socket reached **147,176 requests/s**, up **20.7%**.

**Native Rust vs Python.** A separate v0.2.0 comparison used a 301-OID responder on the same two-vCPU Linux host. The figures below are medians over 5–7 rounds. The Python bindings used a separate responder process.

| SNMPv2c workload | Rust v0.2.0 | PyO3 v0.2.0 | Pure Python `trishul-snmp` v0.7.2 | `pysnmp` 7.1.32 |
|---|---:|---:|---:|---:|
| Sequential GET (500) | 42,447 req/s | 29,250 req/s | 12,817 req/s | 2,212 req/s |
| Concurrent GET (32 × 20) | 157,559 req/s | 89,390 req/s | 14,398 req/s | 2,272 req/s |
| Walk (200 OIDs) | 5.37 ms | 5.97 ms | 34.00 ms | 153.92 ms |
| Bulkwalk (200 OIDs, 25 repetitions) | 270.5 µs | 423.4 µs | 3.26 ms | 20.78 ms |

These numbers measure local processing and UDP loopback, not throughput on a device network. See the [full benchmark report](docs/benchmarks.md) for latency, startup, comparisons with v0.1.1, allocation counts, Python call overhead and Criterion commands.

The [Rust implementation](docs/architecture.md) writes BER messages into one buffer and borrows slices when decoding. OIDs with up to 12 arcs fit inline. Boxing optional MIB metadata reduced `VarBind` from 344 to 96 bytes between v0.1.1 and v0.2.0.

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
