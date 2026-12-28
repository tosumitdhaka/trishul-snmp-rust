# Releasing `trishul-snmp-rust`

This runbook covers cutting a synchronized release across:
1. `trishul-snmp` (crates.io — canonical library + `tsnmp` binary)
2. `tsnmp` (crates.io — lockstep alias crate)
3. `trishul-snmp-rust` (PyPI — ABI3 Python wheels & sdist)
4. GitHub Release (changelog notes and Python distribution assets; no prebuilt CLI archive)

## 1. Pre-Release Checklist

1. **Bump versions in lockstep** across all manifests:
   - `Cargo.toml` (`[workspace.package].version`)
   - `crates/tsnmp/Cargo.toml` (`trishul-snmp` dependency `version = "=X.Y.Z"`)
   - `crates/trishul-snmp-py/Cargo.toml` (`[package].version`)
   - `crates/trishul-snmp-py/pyproject.toml` (`[project].version`)
   - Update local package entries in `Cargo.lock` and `crates/trishul-snmp-py/Cargo.lock`; do not refresh unrelated dependencies.
2. **Update `CHANGELOG.md`** with a `## [X.Y.Z] - YYYY-MM-DD` section (Added / Changed / Fixed / Security).
3. **Run the full local verification gate:**
   ```bash
   cargo fmt --all -- --check
   cargo fmt --manifest-path crates/trishul-snmp-py/Cargo.toml -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo clippy --manifest-path crates/trishul-snmp-py/Cargo.toml --all-targets --all-features -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features -j 1
   cargo test --workspace --all-features --locked
   RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo +nightly-2026-12-21 doc --lib --no-deps --all-features --locked -j 1
   cargo check --examples --all-features
   ```
4. **Verify the installed PyO3 wheel and list the Rust package contents.** The script below uses Linux and Python 3.11+ to build and inspect the artifact. The wheel still targets Python 3.10+ through ABI3.
   ```bash
   bash .github/scripts/test-installed-wheel.sh
   cargo package --list -p trishul-snmp
   ```

The wheel check installs the local artifact in a fresh virtual environment outside the checkout. It runs both binding test files, an authenticated Python V3 loopback test, and `tsnmp version` for both Rust entry points. This does not publish a package. The alias's exact registry dependency becomes installable only after the new canonical crate is published.

For the unreleased v0.2.5 candidate, the [Linux wheel check](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52367979401/job/161976480367) installed a local `cp310-abi3-manylinux_2_34_x86_64` wheel under CPython 3.11.18 and passed all 22 binding tests. A separate authenticated Python V3 test verified four loopback datagrams (discovery, known GET, timed-out multi-OID GET, known GET); invalid input added none. Both CLI entry points reported 0.2.5. This was a local artifact check, not a PyPI publication or verification on every supported platform.

## 2. Tag & Publish

1. Merge the `release/vX.Y.Z` PR into `main` and wait for `.github/workflows/ci.yml` to pass on `main` (including MSRV `1.88`, feature matrix, `net-snmp` conformance, `cargo-deny`, `cargo-audit`, and `python-bindings`).
2. Create and push the annotated tag and GitHub Release:
   ```bash
   git checkout main && git pull
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   gh release create vX.Y.Z --title "vX.Y.Z" --notes-file <(awk '/^## \[X\.Y\.Z\]/{f=1;next}/^## \[/{f=0}f' CHANGELOG.md)
   ```
3. Monitor `.github/workflows/publish.yml`. Its manual trigger can publish to registries too; do not dispatch it for packaging tests:
   - Publishes `trishul-snmp` to crates.io, waits for index propagation, then publishes `tsnmp`.
   - Attaches the Python wheels and sdist to the published GitHub Release. CLI installation uses the crates listed above; this workflow does not upload standalone CLI archives.
   - Builds multi-platform `abi3-py310` wheels + sdist and publishes `trishul-snmp-rust` to PyPI.
4. Confirm the published versions on [crates.io/crates/trishul-snmp](https://crates.io/crates/trishul-snmp), [crates.io/crates/tsnmp](https://crates.io/crates/tsnmp), [docs.rs/trishul-snmp](https://docs.rs/trishul-snmp), and [pypi.org/project/trishul-snmp-rust](https://pypi.org/project/trishul-snmp-rust/).
