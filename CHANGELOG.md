# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] (target: 0.2.5)

### Fixed

- Python `V2cClient.get_many` and `V3Client.get_many` raise the mapped batch exception without starting a binding-level fallback for each OID. A response with an agent error or an unexpected varbind count still falls back to ordered single-OID requests. Transport retries and the Rust manager's `tooBig` splitting are unchanged (#23, #41).
- Replaced the removed nightly rustdoc feature gate used on docs.rs and added a CI regression check (#27). This does not rebuild earlier releases on docs.rs.

### Changed

- MIB lookup borrows each OID prefix rather than constructing a new owned probe. Sidecar precedence and ownership of results are unchanged (#25, #42).
- Shared UDP delivery reserves a queue slot before copying. Eligible dispatchers can share an immutable receive buffer; public raw subscribers still get independent, mutable vectors (#34, #43).
- Python `SharedPoller` reuses the owned host and community values when looking up an existing session. When formatting varbinds, it reuses a scratch buffer for OID and IPv4 values. The 12-arc inline OID layout is unchanged (#35, #37, #43).

### Benchmarks and tests

- Compared the [v0.2.4 release source with this candidate](docs/benchmarks/release-v0.2.4-v0.2.5.md) in six paired runs. Long MIB prefix and miss throughput improved by 16.5% and 40.8% on the local 5,000-object fixture. Warm 64-target Python polling saved 128 Rust allocations per batch with little throughput change. Some individual Python p99s more than doubled; this is not a general latency guarantee.
- Added a same-revision comparison of generic and production shared UDP polling. This measures two paths, not a release speedup (#24, #42). See the [benchmark methods and limitations](docs/benchmarks.md).
- Fixed the SNMPv3 benchmark's peer setup and added release-mode checks for decoded GETs and all 200 walk rows. The candidate includes the benchmark repair and regression tests, **not** the experimental discovery, engine-ID, key-cache or plaintext encoding changes. The combined measurements could not rule out a material p99 regression; the separate plaintext experiment consistently slowed encoding a one-varbind `noAuthNoPriv` GET. [Evidence and disposition](docs/benchmarks/stage-d-disposition.md) (#36, #44).

## [0.2.4] - 2026-12-21

### Fixed

- **Concurrent SNMPv3 `EngineRecoveryPending` race & leaked waiter entries (#30)**: Keyed pending SNMPv3 recovery reports by `msg_id` (`UsmEngineState::recovery_by_msg_id` with FIFO oldest-entry eviction via `recovery_order`, bounded at 64 entries) with `SecurityModel::take_recovery_for_msg_id`, keeping `recovery_report` synchronized on `take_recovery()` and avoiding fallback cross-delivery when `inbound_msg_id` is `Some(_)`. Stored `(request_id, WaiterSlot)` in `msg_id_waiters` so `RequestDispatcher::claim_error_waiter` removes the matching `request_waiters` entry in O(1) so error/recovery paths never leave stale entries.
- **`v1_get_bulk` empty non-repeater handling & `error_index` remapping (#31)**: Preserved empty `NoError` `GetNext` responses for non-repeaters and repeaters as `SnmpValue::EndOfMibView`, and remapped forwarded `error_index` to the caller's 1-based input OID index instead of the single-OID sub-request index.
- **`V3ReplayGuard::check_with_auth` LRU ordering (#32)**: Deferred `touch_engine` until after boots, time-window, and duplicate-salt checks succeed (and skipped redundant touches for newly adopted engines) so rejected or replayed packets cannot keep stale engine entries hot in the LRU cache.
- **`SharedUdpTransport` full-channel drop accounting (#33)**: Added an atomic `dropped_datagrams` counter exposed via `SharedUdpTransport::dropped_datagrams()` and a power-of-two rate-limited warning log when inbound datagrams are dropped due to `TrySendError::Full`.

### Changed

- **`raw_waiters` `AtomicU32` fast path & `SharedPoller` `std::sync::RwLock` (#35)**: Guarded `RequestDispatcher::route_inbound`'s `raw_waiters` lookup with an `AtomicU32` active-waiter count so the common path skips locking `demux`, and switched Python `SharedPoller::sessions` from `tokio::sync::Mutex` to `std::sync::RwLock` (never holding guards across `.await`).
- **`decode_unsigned` `u64` fast path (#37)**: Used `u64` accumulation for 1–8 byte unsigned BER integers in `decode_unsigned`, reserving `u128` for the 9-byte boundary/overflow path with identical validation and error messages.

## [0.2.3] - 2026-12-11

### Added

- **Documentation overhaul & living guides**: Added [`docs/guide.md`](docs/guide.md) (practical `v0.2.2`/`v0.2.3` Rust cookbook) and [`docs/releasing.md`](docs/releasing.md) (synchronized crates.io + PyPI release runbook), rewrote [`docs/architecture.md`](docs/architecture.md) for the `v0.2.3` zero-copy architecture, archived completed historical plans under `docs/archive/`, updated [`docs/cli.md`](docs/cli.md) (`-E`/`--context-engine-id`, `--allow-non-increasing`, `DISPLAY-HINT`), and added `[package.metadata.docs.rs]` (`all-features = true`, `--cfg docsrs`) for feature-gate badges on docs.rs.
- **PyO3 ergonomics (`trishul-snmp-rust`)**: Added typed SNMPv2 exception sentinels (`NoSuchObject`, `NoSuchInstance`, `EndOfMibView`), `close()` + Python context manager support (`with ... as client:`) on `V2cClient`/`V3Client`/`SharedPoller`, and `bind_addr`/`max_concurrency` options on `SharedPoller`.

### Changed

- **Hot-path performance optimizations (Phase 2 Waves 1–3, 15 optimizations)**: Optimized BER/v3 codec encoding & decoding, lock-free atomic `request_id` allocation and direct waiter dispatch in `RequestDispatcher`, `SharedUdpTransport` fan-out, `WalkStream` cursor handling, `SnmpResponder` lookup/encoding, and PyO3 FFI marshaling — yielding **+9.4%** sequential v2c GET (37,442 req/s), **+14.1%** concurrent 32×20 v2c GET (159,766 req/s), **+20.7%** shared 1-socket fleet polling (147,176 req/s), **+6.2%** 200-OID walk (5.3 ms), **+15.1%** 200-OID bulkwalk (262.5 µs), and **+3.6%** sequential v3 `authPriv` GET (30,967 req/s) over `v0.2.2`.
- **License metadata alignment**: Aligned `crates/trishul-snmp-py/{Cargo.toml,pyproject.toml}` license metadata to `MIT`, matching root `Cargo.toml` and `LICENSE`.

### Fixed

- **Security, protocol & concurrency hardening (Phase 1, 28 fixes)**:
  - Bounded `SnmpResponder` GETBULK total varbind expansion and safely dropped empty bulk replies exceeding tiny `max_response_bytes` without exiting the serve loop.
  - Enabled multi-session same-target fan-out and automatic channel cleanup on drop in `SharedUdpTransport`.
  - Enforced `Oid` shape validation and `MAX_OID_ARCS` (128) on `serde::Deserialize`; bounded `EngineCache` (4,096 LRU) and `UsmKeyCache` (1,024 LRU) capacities with `clear()`.
  - Hardened USM localized-key length validation, 3DES Reeder key extension, asymmetric ±150 s time-window checks, REPORT engine-ID length bounds, and `noAuthNoPriv` `InformRequest` acceptance in `NotificationListener`.
  - Rejected v1 `Trap` PDUs inside `ScopedPDU` and enforced symmetric v1 encode/decode validation; fixed `tooBig` split `error_index` alignment, `allow_non_increasing` echoed-cursor skipping, v1 `get_bulk` early termination on exhausted columns, `MibBundle::search(..., limit = 0)`, and constrained `DISPLAY-HINT` rendering.
- **Rustdoc & example polish**: Fixed broken default fixture path in `examples/mib_walk.rs` (`fixtures/bundles/SNMPv2-MIB.json`), cleaned 30+ dangling `///.` / `///:` punctuation artifacts and internal section references across `src/`, and corrected `crates/trishul-snmp-py/README.md` import overhead metric (`+1.93 ms`).
- **Release workflow (`publish.yml`)**: Passed `--repo "${{ github.repository }}"` to `gh release upload` in `.github/workflows/publish.yml` so asset uploads succeed reliably on GitHub Actions runners.

## [0.2.2] - 2026-12-11

### Added

- **Automatic `tooBig` batch splitting for `Manager::get` & `Manager::get_next`**: Multi-OID batches that receive `ErrorStatus::TooBig` are transparently halved and retried recursively, stitching varbinds back in original request order (single-OID `TooBig` responses still propagate cleanly).
- **Non-increasing / cycle-protected walk mode (`WalkOptions::allow_non_increasing` / `--allow-non-increasing`)**: Optional tolerance for out-of-order OIDs within a subtree using a bounded `HashSet<Oid>` cycle detector (capped by `max_varbinds` or `DEFAULT_MAX_SEEN_OIDS = 100_000`) while keeping strict ordering as the default.
- **RFC 2579 `DISPLAY-HINT` value rendering**: `src/mib/render.rs` now applies `MibTypeRecord::display_hint` for integer scaling/bases (`d`, `d-<N>`, `x`, `o`, `b`) and octet-string formats (`1x:` MAC addresses, `1d.` IPv4, `2d-1d-1d,1d:1d:1d.1d` `DateAndTime`, `255a` ASCII, `255t` UTF-8, `*` repeat indicators) with graceful fallback on malformed hints.
- **Ergonomic `oid!` macro & `Manager::get_one` shape validation**: Added crate-root `trishul_snmp::oid!(1, 3, 6, 1, ...)` macro and tightened `Manager::get_one` to reject empty or multi-varbind responses with `Error::Protocol`.
- **First-class shared-socket `Manager` constructors & prebound sockets**: Added `Manager::connect_v1_shared`, `Manager::connect_v2c_shared`, `Manager::connect_v3_shared`, and `UdpClient::from_socket` / `from_std_socket`.
- **Shared `EngineCache`, `Manager::rediscover_engine()`, & SNMPv3 proxy polling (`-E` / `--context-engine-id`)**: Added `EngineCache` for sharing discovered engine state across sessions, `Manager::rediscover_engine()` for recovery after agent reboots, and `V3Config::with_context_engine_id` for RFC 3413 proxy polling.
- **Configurable `RetryPolicy` & zero-cost `tracing` instrumentation**: Added `RetryPolicy` (`Fixed` / `Exponential` with jitter) across client configs and `RequestDispatcher`, plus structured `tracing` events/spans when the `tracing` feature is enabled.
- **Roadmap**: Added [`docs/roadmap.md`](docs/roadmap.md) outlining `v0.3.0` priorities.

### Fixed

- **`RequestDispatcher` send-before-register lost-wakeup race**: Registered waiter slots before transmitting datagrams in `send_prepared_request_inner` and `send_raw_and_receive`, eliminating a rare concurrency race under high load (verified with a 32×20×5 stress test).
- **`V3Config::with_key_cache` wiring**: Fixed `SnmpSession::connect_v3` silently dropping configured `UsmKeyCache` instances when constructing `UsmModel`.
- **Dependencies & Dependabot MSRV hygiene**: Upgraded `rasn` dev-dependency to `0.30.0` (updating `tests/rasn_pins.rs`) and pinned RustCrypto `0.12`/`0.8` in `.github/dependabot.yml` to preserve MSRV 1.88.

## [0.2.1] - 2026-12-11

### Added

- **PyPI package & multi-platform wheels (`trishul-snmp-rust` / `trishul_snmp_rust`)**: Renamed the PyO3 Python bindings package to `trishul-snmp-rust` (`import trishul_snmp_rust`), added standalone `crates/trishul-snmp-py/README.md`, and wired ABI3 wheel/sdist builds and PyPI publishing in `.github/workflows/publish.yml`.
- **5-way benchmark documentation & README overhaul**: Updated `README.md` and `docs/benchmarks.md` with same-machine comparisons across Rust `v0.1.1`, Rust `v0.2.x`, PyO3 `trishul-snmp-rust`, pure Python `trishul-snmp`, and `pysnmp`.

### Fixed

- **CI, conformance & security audit gates**: Fixed `--no-default-features --features mib` test gating (`trap_message()`), `net-snmp` conformance ephemeral port allocation and absent-OID query, `python-bindings` `.venv` activation, and `rustsec/audit-check` check-run permissions.
- **Dependency & workflow maintenance**: Updated `getrandom` to `0.4` (MSRV 1.85 compatible, removing duplicate `0.3` from `Cargo.lock`), refreshed `serde_json`/`tokio`/`rustix`/`serde`/`pin-project-lite`/`clap`, grouped Dependabot updates in `.github/dependabot.yml`, and bumped GitHub Actions (`checkout@v7`, `setup-python@v7`, `upload-artifact@v7`, `download-artifact@v8`).

## [0.2.0] - 2026-12-10

### Added

- **Modular feature flags**: `v3`, `mib`, `cli` (all in `default`), plus `serde` and `tracing` (`default-features = false` compiles a lightweight v1/v2c core without crypto, JSON, or CLI dependencies).
- **Zero-copy BER codec & `CompactOid`**: `Oid` uses inline stack storage (`SmallVec`-style up to 12 arcs, `<= 56` bytes), `BerWriter` encodes directly in reverse into a single `Vec<u8>`, and `BerReader` borrows slices without intermediate allocations.
- **Shared-socket `SharedUdpTransport`**: `SharedUdpTransport` multiplexes many targets over a single UDP socket, avoiding per-target socket exhaustion in large fleet polling (first-class `Manager::connect_*_shared` constructors added in `v0.2.2`).
- **Fleet-wide `UsmKeyCache`**: `V3Config::with_key_cache` shares derived `Ku` keys across sessions using identical passphrases, avoiding repeated 1 MiB RFC 3414 KDF runs.
- **Typed `ErrorStatus` & `SnmpValue` ergonomics**: `ErrorStatus` enum covering RFC 3416 codes `0..=18`, `SnmpValue::Integer(i32)` and `Box<Oid>`, lazy `VarBindEnrichment`, and `From` / `Display` / `AsRef` conversions.
- **Python PyO3 bindings (`crates/trishul-snmp-py` / `trishul-snmp-rust`)**: Zero-`unsafe` ABI3 (Python 3.10+) `cdylib` extension exposing `V2cClient`, `V3Client`, `SharedPoller`, and OID/BER codec helpers with GIL release during Tokio I/O, `maturin` wheel builds, and `pytest` suite.
- **RFC crypto KATs, Criterion benchmarks, `proptest` & `cargo-fuzz`**: RFC 3414/4231/7860/NIST SP 800-38A test vectors, 5 Criterion benchmark suites under `benches/`, expanded `proptest` round-trip/truncation/bit-flip properties, 7 `cargo-fuzz` targets under `fuzz/`, and `examples/{v3_get,mib_walk,responder}.rs`.

### Changed

- **Encapsulated builders (`0.1.x` → `0.2.0`)**: `V1Config`, `V2cConfig`, `V3Config`, `ResponderConfig`, and `ListenerConfig` use constructors and `with_*` builder methods; `Target::try_from` replaces fallible `From` conversions; `Pdu::request_id` is `i32`; `AuthProtocol::None_` renamed to `AuthProtocol::None`; `Error` is `#[non_exhaustive]` with `TransportError::Io(Arc<std::io::Error>)`.
- **De-flaked test suite & hardened CI**: `tokio::test(start_paused = true)` + `Notify` synchronization, `#[ignore]` gating for `net-snmp` `snmpd` conformance tests, `Swatinem/rust-cache@v2`, `--locked`, `RUSTDOCFLAGS="-D warnings"`, feature-matrix checks, `cargo-deny` (`deny.toml`), `cargo-llvm-cov`, and `.github/dependabot.yml`.

### Security

- **RFC 3414 USM & replay hardening**: Strict `engine_id` and time-window enforcement on responder and `InformRequest` listener paths, `authNoPriv` `usmStatsNotInTimeWindows` REPORT emission per RFC 3414 §3.2.7a/8b, `msg_id` and engine-length validation during discovery, forward-latching replay guard with integer-second arithmetic, and `Zeroizing` wrappers on key material and passphrases.
- **Symlink-safe MIB loader & bounded allocations**: Indefinite-length BER rejection, `MAX_PDU_VARBINDS` and `MAX_SNMP_STRING_BYTES` caps, and strict JSON MIB bundle schema/size bounds.

## [0.1.1] - 2026-10-06

### Added

- **`tsnmp` alias crate**: `tsnmp` and `trishul-snmp` on crates.io are the
  same project — both names resolve to this toolkit and both install the
  same `tsnmp` CLI binary. Published in lockstep; the canonical name
  remains `trishul-snmp`.

- **Ergonomic root re-exports**: `Manager`, `V1Config`, `V2cConfig`, `V3Config`,
  `WalkOptions`, `Error`, `Oid`, `SnmpValue`, `VarBind`, `Target`, `MibBundle`,
  `ListenerConfig`, `Notifier`, `NotificationListener`, `decode_notification`,
  and `SnmpResponder` are importable directly from the crate root
  (`use trishul_snmp::Manager`). The full module paths remain valid.
- **Benchmarks**: reproducible comparison scripts against the Python reference
  (CLI-level, library-level, agent-floor decomposition, codec microbench,
  resource usage) under `benchmarks/`, with the measured results documented in
  `docs/benchmarks.md`.
- **Amortized-O(1) replay-guard engine LRU**: the v3 notification listener's
  engine recency tracking now uses lazy tombstones (a touched engine pushes a
  fresh recency entry; superseded entries are compacted once the dead count
  reaches the live bound) instead of an O(cap) scan + `VecDeque::remove` under
  the guard mutex per datagram. Eviction order and first-seen re-adoption
  semantics are unchanged.
- **Responder panic observability**: `SnmpResponder::recent_panics()` drains the
  payload texts of the most recent handler panics (bounded at 32, oldest
  dropped), pairing the existing `panic_count()` with *what* panicked.
- **authPriv send coverage**: full-path v3 authPriv INFORM and trap send
  round-trips (our `Notifier` → our `V3NotificationListener` on loopback:
  encode + AES-128-CFB encrypt + MD5 auth, verify + decrypt + auto-ack),
  closing the Phase-4 parity gap for authPriv SEND tests.
- **Cargo examples**: `examples/get.rs`, `examples/walk.rs`, and
  `examples/listen.rs` — runnable v2c GET / subtree walk / one-trap listen
  programs, documented against the repo's `benchmarks/bench-snmpd.conf` agent.
- **Cross-platform CI**: the test job now runs on ubuntu, macOS, and Windows
  (formatting/clippy/docs/MSRV stay ubuntu-only). The OS-specific code paths
  (`SystemRng` entropy source, unix-only `~user` bundle-path expansion and
  symlink-containment tests) are cfg-gated; the conformance suite remains
  env-gated and self-skips where `snmpd` is unavailable.

### Fixed

- The 0.1.0 entry documented the import path `trishul_snmp::Manager`, which did
  not resolve in 0.1.0; the root re-exports above make that path real.

## [0.1.0] - 2026-10-06

### Added

- **Manager** (`trishul_snmp::Manager`): SNMPv1, v2c, and v3-USM connections with
  GET, GETNEXT, GETBULK, `walk`, and `bulkwalk`. V1 requests transparently
  downgrade GETBULK to GETNEXT. v3 includes engine discovery, engine-time
  window adoption, and single-retry recovery from `usmStatsNotInTimeWindows`
  REPORTs.
- **Notifications** (`trishul_snmp::notify`): trap send across every
  cross-version combination (v1, v2c, and v3-USM traps; v3 informs with
  retry), plus v1/v2c and v3 notification listeners with a replay guard and a
  nine-reason drop taxonomy (`DropCounts`). Offline decode of captured
  notification datagrams (`decode_notification`).
- **Read-only responder** (`trishul_snmp::responder`): a v1/v2c/v3 responder
  and simulator answering GET/GETNEXT/GETBULK with
  `noSuchObject`/`endOfMibView` synthesis and GETBULK response truncation;
  SET is rejected (v1 `readOnly`, v2c/v3 `notWritable`).
- **MIB bundles** (`trishul_snmp::mib`): consumer of tsmi compiled-JSON bundles
  (schema ≤ 1.1) with symbol resolution, OID lookup, search, and
  enum/BITS/units enrichment for manager, notifier, and listener output.
- **CLI** (`tsnmp`): 11 subcommands — `translate`, `get`, `getnext`, `getbulk`,
  `walk`, `bulkwalk`, `trap`, `inform`, `listen`, `decode-notification`, and
  `version` — with text/JSON output and secrets passed via environment
  variables instead of the command line.

### Security

- **USM authentication and privacy**: MD5, SHA-1, and the SHA-2 family
  (SHA-224/256/384/512) HMAC authentication; AES-128/192/256-CFB and 3DES-EDE
  privacy. DES-CBC is intentionally unsupported.
- **Bounded replay-guard engine tracking**: the v3 notification listener's
  replay guard tracks at most 1024 distinct engine IDs (LRU); a listener
  hearing many distinct engine IDs cannot grow its per-engine state without
  bound.
- **Symlink-safe manifest containment**: MIB bundle manifests are resolved
  through symlinks and rejected when an entry points outside the bundle
  directory.
