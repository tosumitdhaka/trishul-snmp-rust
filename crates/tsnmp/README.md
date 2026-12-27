# tsnmp

Alias crate: `tsnmp` and `trishul-snmp` are the same project.

This crate exists so both names on crates.io resolve to the Rust SNMP toolkit — async SNMP manager (v1/v2c/v3-USM), shared-socket fleet polling (`SharedUdpTransport`), notification send/receive with replay guard, read-only responder, compiled-JSON MIB enrichment (enums, `BITS`, `UNITS`, RFC 2579 `DISPLAY-HINT`), and the `tsnmp` CLI (11 subcommands).

## Install CLI

```sh
cargo install tsnmp
tsnmp get --host 10.0.0.10 1.3.6.1.2.1.1.3.0
```

## Use as a Library

Either crate name provides the identical Rust library and `tsnmp` binary:

```sh
cargo add trishul-snmp   # canonical
cargo add tsnmp          # alias, identical
```

## Documentation & Releases

- Repository & Quickstart: <https://github.com/tosumitdhaka/trishul-snmp-rust>
- API Reference (docs.rs): <https://docs.rs/trishul-snmp>
- Rust Library Guide: <https://github.com/tosumitdhaka/trishul-snmp-rust/blob/main/docs/guide.md>
- CLI Reference: <https://github.com/tosumitdhaka/trishul-snmp-rust/blob/main/docs/cli.md>
