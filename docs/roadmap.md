# Roadmap (`v0.3.0` and Beyond)

`v0.2.x` established the zero-copy BER/OID/USM core, shared-socket fleet polling, `tooBig` batch recovery, cycle-protected walks, RFC 2579 `DISPLAY-HINT` rendering, `tsnmp` CLI, and `trishul-snmp-rust` PyO3 Python bindings.

`v0.3.0` focuses on closing the remaining enterprise agent, MIB, transport, and compliance gaps while preserving `#![forbid(unsafe_code)]` and minimal-dependency defaults:

## 1. SNMP `SET` & Production `SnmpResponder`
- **Client `SET` (`Manager::set`):** Support SNMPv1/v2c/v3 `SetRequest` with typed `SnmpValue` inputs and CLI `tsnmp set`.
- **Async responder handlers & two-phase `SET` transactions:** Upgrade `ResponderSource` to support async handlers and whole-request validate/commit/undo/free `SET` transactions with bounded shutdown draining.
- **Multi-user USM & VACM (RFC 3415):** Support multiple USM users per responder, View-based Access Control Model (views, groups, read/write/notify access rules), persisted `snmpEngineBoots` across restarts, and automatically populated standard `SNMP-FRAMEWORK-MIB` / `SNMP-USER-BASED-SM-MIB` counters (`snmpEngine*`, `usmStats*`).

## 2. MIB Engine Upgrades
- **Table index codec (`IndexSchema`):** Build typed table index decoding and encoding directly on top of the `index` and `augments` metadata already present in compiled `trishul-smi` JSON bundles (supporting `Integer32`, `IpAddress`, fixed/length-prefixed `OctetString`, `IMPLIED` trailing indexes, and `OBJECT IDENTIFIER` indexes).
- **Optional direct `.mib` loading:** Evaluate an optional pure-Rust `.mib` parser feature (via a `trishul-smi` Rust crate or `mib-rs` adapter) so callers with raw vendor `.mib` files do not require an external pre-compilation step.

## 3. Opt-In Protocol Quirk Resilience
- **`DecodeConfig` & `DecodeAnomaly`:** Keep strict RFC parsing as the default while adding opt-in compatibility controls for real-world hardware quirks (non-minimal BER lengths, oversized integers/counters, trailing bytes) with structured anomaly reporting.
- **Multihomed UDP reply handling (`strict_source`):** Allow unconnected/permissive source-IP correlation when polling multihomed routers that reply from a secondary interface IP.

## 4. Transports & Notification Pipelines
- **SNMP over TCP (RFC 3430):** Add `TcpTransport` for large walks, WAN links, and firewall-friendly environments without UDP fragmentation.
- **Deferred `InformRequest` acknowledgement & runtime-free processors:** Support application-controlled Inform acknowledgement (persist/process notification before sending `Response`, with `tooBig` fallback) and caller-owned I/O via synchronous `NotificationProcessor` / `CommandProcessor` entry points.

## 5. Optional FIPS-140 Cryptographic Backend
- **`crypto-fips` feature (`aws-lc-rs`):** Add an optional FIPS-140 validated cryptographic backend alongside the default pure-Rust `RustCrypto` backend (excluding MD5 and 3DES in FIPS mode and accelerating `password_to_ku` via hardware SHA-NI/assembly).
