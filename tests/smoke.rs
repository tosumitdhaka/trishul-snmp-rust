//! Smoke test: proves the library links and `VERSION` mirrors Cargo.toml.

#[test]
fn crate_version_matches_manifest() {
    assert_eq!(trishul_snmp::VERSION, env!("CARGO_PKG_VERSION"));
}
