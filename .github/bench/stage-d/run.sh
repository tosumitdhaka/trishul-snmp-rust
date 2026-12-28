#!/usr/bin/env bash
set -euo pipefail
T="$RUNNER_TEMP/stage-d"
mkdir -p "$T/evidence" "$T/bin"
git rev-parse HEAD > "$T/evidence/head.txt"
git rev-parse 'HEAD^{tree}' >> "$T/evidence/head.txt"
rustc -Vv | tee "$T/evidence/rustc.txt"
sha256sum Cargo.lock benches/{usm,client_loopback}.rs benches/support/usm_fixture.rs > "$T/evidence/inputs.sha"
lscpu > "$T/evidence/cpu.txt"
taskset -pc $$ | tee "$T/evidence/affinity.txt"
# Both release-mode executables use *identical* operations, inputs, validation and features.
# Different target directories; never relabel or reuse a binary from another arm.
for kind in plain alloc; do
  wd="$T/$kind"; git worktree add --quiet --detach "$wd" HEAD
  mkdir -p "$wd/examples/d0"
  cp .github/bench/stage-d/probe.rs "$wd/examples/d0_probe.rs"
  sed -i 's/^mod counter;/#[path = "d0\/counter.rs"] mod counter;/' "$wd/examples/d0_probe.rs"
  cp ".github/bench/stage-d/$kind.rs" "$wd/examples/d0/counter.rs"
  (cd "$wd" && CARGO_TARGET_DIR="$T/target-$kind" cargo build --locked --release --all-features --example d0_probe)
  cp "$T/target-$kind/release/examples/d0_probe" "$T/bin/$kind"
done
sha256sum "$T/bin/"* > "$T/evidence/binaries.sha"
test "$(sha256sum "$T/bin/plain" | cut -d' ' -f1)" != "$(sha256sum "$T/bin/alloc" | cut -d' ' -f1)"
cp .github/bench/stage-d/grid.py "$T/evidence/grid.py"
python3 .github/bench/stage-d/grid.py "$T/bin" "$T/evidence"
# Cargo's 'check --benches' does NOT execute the fixture.
cargo bench --all-features --locked --bench usm -- --test
cargo bench --all-features --locked --bench client_loopback -- 'client_loopback/v3_authpriv' --test
cargo test --all-features --locked --release --test v3_manager -- --test-threads=1
cargo test --all-features --locked --release --lib security::usm
