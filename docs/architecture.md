# `trishul-snmp-rust` Architecture (`v0.2.x`)

This document describes the current architecture of `trishul-snmp-rust` — workspace layout, module dependency DAG, zero-copy BER/OID/USM internals, concurrent transport multiplexing, notification/responder pipelines, error taxonomy, and deterministic test seams.

## 1. Design Principles

| Area | Choice |
|---|---|
| **Safety** | `#![forbid(unsafe_code)]` across library, CLI, and PyO3 bindings; `Zeroizing` key material and redacted `Debug` on all credentials |
| **Codec** | Forward-writing `BerWriter` and slice-borrowing `BerReader` (strict BER/DER validation; `rasn` is `dev-dependencies` only for differential pin tests) |
| **OID & VarBind Memory** | 12-arc inline `Oid` (56 B, zero heap allocs for typical OIDs); `SnmpValue` (32 B, `ObjectIdentifier(Box<Oid>)`); boxed `Option<Box<VarBindEnrichment>>` (`VarBind` = 96 B) |
| **Async Runtime** | Async-first on Tokio; concurrent request-ID/msg-ID demultiplexing with no session-wide lock |
| **Crypto** | Pure-Rust RustCrypto (`hmac`, `md-5`, `sha1`, `sha2`, `aes`, `cfb-mode`, `des`, `subtle`, `zeroize`); DES-CBC intentionally unsupported |
| **Feature Modularity** | `default = ["v3", "mib", "cli"]`; `default-features = false` yields a minimal v1/v2c core; optional `serde` and `tracing` |
| **MSRV & License** | Rust Edition 2024, MSRV 1.88, MIT License |

## 2. Workspace & Repository Layout

```text
trishul-snmp-rust/
├── Cargo.toml                      # Workspace root + canonical `trishul-snmp` crate & `tsnmp` bin
├── src/
│   ├── lib.rs                      # Crate root & ergonomic public re-exports
│   ├── error.rs                    # #[non_exhaustive] Error, ProtocolError, TransportError, BundleError
│   ├── log.rs                      # Optional `tracing` instrumentation macros (no-op when feature off)
│   ├── time.rs                     # Clock & Rng test seams + SystemClock / SystemRng (getrandom)
│   ├── util.rs                     # Unpoisoned lock helpers & shared utilities
│   ├── target.rs                   # Target enum (Numeric | Symbolic) + IntoTarget
│   ├── session.rs                  # SnmpSession (shared security, transport, dispatcher, MIB bundle)
│   ├── server_support.rs           # Shared responder/listener UDP server helpers
│   ├── types/
│   │   ├── oid.rs                  # 12-arc inline Oid, MAX_OID_ARCS (128), oid! macro, well_known OIDs
│   │   ├── value.rs                # SnmpValue enum (Integer(i32), Box<Oid>, Ipv4Addr, etc.)
│   │   └── varbind.rs              # VarBind (96 B), boxed VarBindEnrichment, Response, ErrorStatus
│   ├── codec/
│   │   ├── mod.rs                  # BerWriter (nested-length backfill) & BerReader (borrowing)
│   │   ├── types_codec.rs          # Strict BER encode/decode for Oid & SnmpValue
│   │   ├── pdu.rs                  # Typed Pdu (Standard | V1Trap), StandardPduKind, V1TrapFields
│   │   ├── message.rs              # SNMPv1/v2c SnmpMessage encode/decode & version checks
│   │   └── v3.rs                   # V3Message, UsmSecurityParameters, ScopedPdu, auth-offset patching
│   ├── security/
│   │   ├── mod.rs                  # SecurityModel enum (Community | Usm), UnwrapOutcome, RawExchange
│   │   ├── community.rs            # CommunityModel, CommunityConfig, constant-time community compare
│   │   └── usm/
│   │       ├── mod.rs              # UsmModel, UsmUser, AuthKey/PrivKey, V3Config, discovery/recovery
│   │       ├── kdf.rs              # RFC 3414 Ku/Kul, RFC 7860 SHA-2, Blumenthal AES-192/256, Reeder 3DES
│   │       ├── auth.rs             # CompiledAuthKey template, stamp_auth, zero-alloc verify_auth
│   │       ├── priv.rs             # CompiledPrivCipher (AES-128/192/256-CFB, 3DES-EDE) + salt rules
│   │       └── engine.rs           # Bounded EngineCache, UsmKeyCache, UsmLocalEngine, peer time anchors
│   ├── transport/
│   │   ├── udp.rs                  # UdpTransport trait, UdpClient (IPv4/IPv6, from_socket), UdpServer
│   │   ├── shared.rs               # SharedUdpTransport (single-socket multi-target fan-out)
│   │   └── dispatcher.rs           # RequestDispatcher (atomic IDs, dual-key demux, RetryPolicy)
│   ├── manager/
│   │   ├── mod.rs                  # Manager (connect_v1/v2c/v3 + _shared, get/get_one/get_next/get_bulk, tooBig split, rediscover_engine)
│   │   ├── walk.rs                 # WalkOptions (allow_non_increasing + cycle detection), WalkStream
│   │   └── v1_bulk.rs              # Transparent v1 GETBULK → batched GETNEXT downgrade
│   ├── notify/
│   │   ├── sender.rs               # Notifier (v1/v2c/v3 traps & informs)
│   │   ├── listener.rs             # Unified NotificationListener (v1/v2c & v3), DropCounts
│   │   ├── replay.rs               # Bounded-LRU V3ReplayGuard (amortized O(1) recency, forward latching)
│   │   ├── v3_path.rs              # Discovery REPORT encoding & InformRequest authoritative validation
│   │   └── event.rs                # NotificationEvent + offline decode_notification
│   ├── responder/
│   │   ├── mod.rs                  # SnmpResponder (read-only v1/v2c/v3, GETBULK bounds/truncation, panic isolation)
│   │   ├── sources.rs              # ResponderSource trait, InMemoryObjectSource (BTreeMap), Callback
│   │   └── rules.rs                # Deterministic simulation rules (Counter, Uptime, Timestamp, Random)
│   ├── mib/
│   │   ├── mod.rs                  # MibBundle (Clone via Arc)
│   │   ├── model.rs                # Serde schema-1.1 types (`trishul-smi` compiled JSON)
│   │   ├── loader.rs               # Symlink-safe bundle loader & sidecar ingestion
│   │   ├── registry.rs             # Exact/longest-prefix OID & symbol indexes
│   │   └── render.rs               # Enum, BITS, UNITS, and RFC 2579 DISPLAY-HINT rendering
│   ├── cli/                        # Feature-gated (`cli`) clap definitions, validation & text/JSON output
│   └── bin/tsnmp.rs                # Thin binary entrypoint calling `trishul_snmp::cli::run()`
├── crates/
│   ├── tsnmp/                      # Lockstep crates.io alias crate re-exporting `trishul_snmp::*`
│   └── trishul-snmp-py/            # PyO3 (`abi3-py310`) `trishul-snmp-rust` Python bindings (excluded from workspace)
├── benchmarks/tsnmp-bench/         # Workspace cross-language harness
├── benches/                        # 6 Criterion benchmark suites (codec, oid, usm, mib, responder, client_loopback)
├── fuzz/                           # 7 cargo-fuzz / libFuzzer targets (excluded from workspace)
├── examples/                       # Runnable Cargo examples (get, walk, v3_get, mib_walk, listen, responder)
├── fixtures/                       # Vendored crypto KATs, MIB bundles, wire goldens, snmpd configs
└── tests/                          # Unit, integration, property, rasn-pin, hardening & snmpd conformance suites
```

## 3. Core Subsystems

### 3.1 Zero-Copy BER Codec (`src/codec/`)
- **Encode (`BerWriter`):** Appends ASN.1 TLV fields in order. When a nested frame closes, the writer backfills its definite length and adjusts tracked offsets. A complete SNMPv3 packet may use intermediate buffers; this is not a single-allocation guarantee. For SNMPv3 authenticated packets, `encode_v3_message_with_auth_offset` writes a zeroed `authParams` placeholder and returns its exact byte offset so `stamp_auth` splices the truncated HMAC in place.
- **Decode (`BerReader`):** Borrows `&[u8]` slices directly with zero intermediate TLV allocations, rejecting indefinite lengths, constructed `OCTET STRING`s, trailing bytes, non-minimal unsigned integer encodings, oversized integers, and OIDs exceeding `MAX_OID_ARCS` (128).
- **Regression Pins:** `tests/rasn_pins.rs` retains `rasn` as a dev-dependency to cross-check wire semantics alongside `fixtures/wire-golden/` and 7 `cargo-fuzz` targets.

### 3.2 Compact Core Types (`src/types/`)
- **`Oid` (56 B):** Stores up to 12 `u32` arcs inline on the stack (`OidStorage::Inline`); longer OIDs spill to `Box<[u32]>`. Lexicographic `Ord` matches SNMP MIB tree ordering directly. Constructed via `Oid::parse`, `Oid::from_arcs`, or the crate-root `oid!` macro.
- **`SnmpValue` (32 B):** Typed enum covering RFC 2578/3416 primitives (`Integer(i32)`, `OctetString`, `Null`, `ObjectIdentifier(Box<Oid>)`, `IpAddress(Ipv4Addr)`, `Counter32`, `Gauge32`, `TimeTicks`, `Opaque`, `Counter64`, `NoSuchObject`, `NoSuchInstance`, `EndOfMibView`).
- **`VarBind` (96 B):** Stores `oid`, `value`, and `Option<Box<VarBindEnrichment>>` (allocated lazily only when MIB enrichment or explicit rendering is applied).

### 3.3 Security & USM (`src/security/`)
- **Enum Dispatch (`SecurityModel`):** Static `Community(CommunityModel) | Usm(Box<UsmModel>)` dispatch returning typed `UnwrapOutcome` (`Ok`, `NotForUs`, `Malformed`, `AuthFailed`, `EngineRecoveryPending`).
- **Pre-Compiled Key Templates:** `CompiledAuthKey` caches the pre-keyed HMAC state and `CompiledPrivCipher` caches expanded AES/3DES key schedules, eliminating per-packet KDF and key-schedule setup.
- **Bounded Shared Caches (`src/security/usm/engine.rs`):**
  - `UsmKeyCache`: Shares RFC 3414 `Ku` keys across sessions with the same authentication protocol and passphrase. The shared cache holds 256 entries by default and evicts in insertion order, without promoting hits. Per-model localized-key caches are separate 64-entry LRUs.
  - `EngineCache`: Bounded cache (default 4,096 entries; insertion order, not access order) sharing discovered `(engine_id, engine_boots, engine_time, monotonic_ref)` per `(host, port)`, updated automatically on `usmStatsNotInTimeWindows` recovery or `Manager::rediscover_engine()`.
- **Strict RFC 3414 Enforcement:** Enforces asymmetric ±150 s time windows, boot-rollback rejection, `authNoPriv` `notInTimeWindows` REPORT recovery under `authPriv`, `msgID`/`msgMaxSize` validation, and `Zeroizing` on all key material and passphrases.

### 3.4 Transport & Concurrent Multiplexing (`src/transport/`)
- **`UdpClient`:** IPv4/IPv6 connected UDP socket with async DNS (`tokio::net::lookup_host`), 2 MiB socket buffers, serialized `open()`, and `from_socket`/`from_std_socket` constructors for prebound sockets.
- **`SharedUdpTransport`:** Single bound unconnected UDP socket fanning out inbound datagrams by peer `SocketAddr` to per-target channels (supporting multiple concurrent sessions per target with automatic cleanup on drop).
- **`RequestDispatcher`:** Lock-free atomic `request_id` allocation and a dual-key leader-follower receive loop matching inbound responses by `request_id` (and `msg_id` for v3 REPORTs) with no session-wide request serialization. Waiter slots are registered **before** transmitting datagrams to eliminate lost-wakeup races. Supports configurable `RetryPolicy` (`Fixed` or `Exponential` with jitter).

### 3.5 Manager & Walk Engine (`src/manager/`)
- **`Manager`:** Unified struct across SNMPv1, v2c, and v3 (`connect_v1`, `connect_v2c`, `connect_v3`, plus `_shared` variants).
- **`tooBig` Batch Splitting:** Multi-OID `get` and `get_next` calls automatically halve and retry on `ErrorStatus::TooBig`, stitching varbinds back in original order and adjusting `error_index` on non-`TooBig` errors.
- **Walks (`WalkStream` / `WalkOptions`):** Supports streaming (`walk_stream`) and collected (`walk`, `bulkwalk`) traversal, v1 transparent GETBULK → batched GETNEXT downgrade, and opt-in `allow_non_increasing` mode with bounded `HashSet<Oid>` cycle detection (`max_varbinds` or `DEFAULT_MAX_SEEN_OIDS = 100_000`).

### 3.6 Notifications, Responder & MIB (`src/notify/`, `src/responder/`, `src/mib/`)
- **Notifications:** `Notifier` sends v1/v2c/v3 traps and informs; unified `NotificationListener` receives v1/v2c/v3 notifications with a bounded-LRU `V3ReplayGuard` (amortized O(1) recency tracking, forward clock latching) and a 9-reason `DropCounts` taxonomy.
- **Responder:** Read-only `SnmpResponder` backed by `ResponderSource` (`BTreeMap<Oid, ObjectValue>` in `InMemoryObjectSource` + deterministic simulation rules), enforcing `msgMaxSize`/varbind caps on GETBULK, `noSuchObject`/`noSuchInstance`/`endOfMibView` synthesis, and `catch_unwind` panic isolation (`panic_count`, `recent_panics`).
- **MIB (`MibBundle`):** Symlink-safe loader for `trishul-smi` compiled-JSON bundles (`schema_version <= 1.1`), exact & longest-prefix OID lookup, symbol resolution, and enrichment with enums, `BITS`, `UNITS`, and RFC 2579 `DISPLAY-HINT` rendering.

### 3.7 PyO3 Python Bindings (`crates/trishul-snmp-py/`)
- Zero-`unsafe` ABI3 (`abi3-py310`) extension exposing `V2cClient`, `V3Client`, `SharedPoller` (with cached shared-socket sessions, `bind_addr`, `max_concurrency`), SNMPv2 exception sentinels (`NoSuchObject`, `NoSuchInstance`, `EndOfMibView`), context-manager support, and BER/OID helpers.
- Releases the Python GIL (`py.allow_threads`) during Tokio network I/O and large codec operations over a single shared multi-threaded Tokio runtime.

## 4. Error Taxonomy & Test Seams

- **`Error` (`#[non_exhaustive]`):** `Protocol(ProtocolError)`, `Transport(TransportError)` (carrying `Arc<std::io::Error>`), `Timeout { attempts }`, `Authentication`, `EngineRecovery(EngineReport)`, `WalkAborted { status: ErrorStatus, index }`, `Bundle(BundleError)`, `Translation(TranslationError)`, and `InvalidInput(String)`.
- **Deterministic Test Seams (`src/time.rs`):** `Clock` (`monotonic`, `unix`) and `Rng` (`fill_bytes`) traits injected into USM engine anchors, replay guards, dispatcher IDs/jitter, and responder simulation rules; dispatcher deadlines use `tokio::time` (`start_paused = true` in tests).
