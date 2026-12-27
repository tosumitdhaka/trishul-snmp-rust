# Releasing `trishul-snmp-rust`

This runbook covers cutting a synchronized release across:
1. `trishul-snmp` (crates.io — canonical library + `tsnmp` binary)
2. `tsnmp` (crates.io — lockstep alias crate)
3. `trishul-snmp-rust` (PyPI — ABI3 Python wheels & sdist)
4. GitHub Release (prebuilt `tsnmp` CLI binaries + changelog notes)

## 1. Pre-Release Checklist

1. **Bump versions in lockstep** across all manifests:
   - `Cargo.toml` (`[workspace.package].version`)
   - `crates/tsnmp/Cargo.toml` (`trishul-snmp` dependency `version = "=X.Y.Z"`)
   - `crates/trishul-snmp-py/Cargo.toml` (`[package].version`)
   - `crates/trishul-snmp-py/pyproject.toml` (`[project].version`)
   - Refresh `Cargo.lock` and `crates/trishul-snmp-py/Cargo.lock`.
2. **Update `CHANGELOG.md`** with a `## [X.Y.Z] - YYYY-MM-DD` section (Added / Changed / Fixed / Security).
3. **Run the full local verification gate:**
   ```bash
   cargo fmt --all -- --check
   cargo fmt --manifest-path crates/trishul-snmp-py/Cargo.toml -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo clippy --manifest-path crates/trishul-snmp-py/Cargo.toml --all-targets --all-features -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features -j 1
   cargo test --workspace --all-features
   cargo check --examples --all-features
   ```
4. **Verify PyO3 bindings & package tarballs:**
   ```bash
   maturin develop --manifest-path crates/trishul-snmp-py/Cargo.toml
   pytest -v crates/trishul-snmp-py/tests/test_bindings.py
   cargo publish --dry-run -p trishul-snmp
   cargo package --list -p trishul-snmp
   ```

## 2. Tag & Publish

1. Merge the `release/vX.Y.Z` PR into `main` and wait for `.github/workflows/ci.yml` to pass on `main` (including MSRV `1.88`, feature matrix, `net-snmp` conformance, `cargo-deny`, `cargo-audit`, and `python-bindings`).
2. Create and push the annotated tag and GitHub Release:
   ```bash
   git checkout main && git pull
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   gh release create vX.Y.Z --title "vX.Y.Z" --notes-file <(awk '/^## \[X\.Y\.Z\]/{f=1;next}/^## \[/{f=0}f' CHANGELOG.md)
   ```
3. Monitor `.github/workflows/publish.yml`:
   - Publishes `trishul-snmp` to crates.io, waits for index propagation, then publishes `tsnmp`.
   - Builds and uploads cross-platform `tsnmp` release tarballs to the GitHub Release.
   - Builds multi-platform `abi3-py310` wheels + sdist and publishes `trishul-snmp-rust` to PyPI.
4. Confirm the published versions on [crates.io/crates/trishul-snmp](https://crates.io/crates/trishul-snmp), [crates.io/crates/tsnmp](https://crates.io/crates/tsnmp), [docs.rs/trishul-snmp](https://docs.rs/trishul-snmp), and [pypi.org/project/trishul-snmp-rust](https://pypi.org/project/trishul-snmp-rust/).
