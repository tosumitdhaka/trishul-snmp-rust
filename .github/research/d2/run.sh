#!/usr/bin/env bash
set -euo pipefail
BASE=9a6a9eea29a91f447006821fc173e06c7259b146
B=693a9c38a5860e0f7b84a30327dfc58a677665c9
C=868dbecc08b88200acacbe8b5339142a8ee0fdc9
HIST=d8c4265588e1f4add4dd6fe3c93d3eca7ea8688d
T="$RUNNER_TEMP/d2"
mkdir -p "$T/evidence" "$T/bin"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(git rev-parse "$C^")" = "$B"
test "$(git rev-parse "$B^")" = "$BASE"
test "$(git diff --name-only "$BASE" "$B")" = src/security/usm/tests.rs
test "$(git diff --name-only "$B" "$C")" = src/security/usm/mod.rs
test -z "$(git diff "$C" HEAD -- src benches Cargo.toml Cargo.lock .github/workflows/ci.yml)"
git diff "$B" "$C" | git patch-id --stable | cut -d' ' -f1 > "$T/evidence/new-delta"
git diff 1b8f5d85aa24c12447733dd74a1ed71938826979 fac618fe70fb2bf828f9d45542463bcab125e1f2 | git patch-id --stable | cut -d' ' -f1 > "$T/evidence/historical-delta"
cmp "$T/evidence/new-delta" "$T/evidence/historical-delta"
printf 'conservative %s\nA %s\nB %s\n' "$BASE" "$B" "$C" | tee "$T/evidence/arms.txt"
rustc -Vv | tee "$T/evidence/rustc.txt"
cargo -V >> "$T/evidence/rustc.txt"
lscpu > "$T/evidence/cpu.txt"
for f in cpu.max memory.max cpuset.cpus.effective; do cat "/sys/fs/cgroup/$f" >> "$T/evidence/cgroup.txt" || :; done
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
printf '%s\n' "$cpu" | tee "$T/evidence/pinned-cpu.txt"
python3 -c 'import time; x=[time.perf_counter_ns() for _ in range(10000)]; import statistics; print("Python harness perf-counter consecutive median ns:",statistics.median(b-a for a,b in zip(x,x[1:])))' > "$T/evidence/clock.txt"
sudo apt-get -qq update && sudo apt-get install -y --no-install-recommends snmpd snmp
for arm in A B; do
  ref="$B"; if [[ "$arm" = B ]]; then ref="$C"; fi
  wd="$T/src-$arm"; git worktree add --quiet --detach "$wd" "$ref"
  (cd "$wd" && git rev-parse HEAD &&
   sha256sum src/security/usm/mod.rs src/security/usm/tests.rs Cargo.lock benches/support/usm_fixture.rs) | tee "$T/evidence/inputs-$arm.txt"
  python3 - "$wd" "$arm" <<'PY'
import pathlib,sys
wd,arm=pathlib.Path(sys.argv[1]),sys.argv[2]
mod=(wd/'src/security/usm/mod.rs').read_text()
assert ('struct OutboundEngine' in mod)==(arm=='B')
assert ('peer_id.get_mut(..id.len())' in mod)==(arm=='B')
PY
  mkdir -p "$wd/examples/d0"
  cp .github/research/d2/probe.rs "$wd/examples/d0_probe.rs"
  sha256sum "$wd/examples/d0_probe.rs" | cut -d' ' -f1 > "$T/evidence/probe-$arm.sha"
  for kind in plain alloc; do
    target="$T/target-$arm-$kind"; build="$T/build-$arm-$kind"
    git show "$HIST:.github/bench/stage-d/$kind.rs" > "$wd/examples/d0/counter.rs"
    sha256sum "$wd/examples/d0/counter.rs" > "$T/evidence/counter-$arm-$kind.sha"
    (cd "$wd"; CARGO_TARGET_DIR="$target" CARGO_BUILD_BUILD_DIR="$build" cargo build --locked --release --all-features --example d0_probe --message-format=json > "$T/$arm-$kind.cargo.jsonl")
    python3 - "$T/$arm-$kind.cargo.jsonl" "$target" <<'PY'
import json,pathlib,sys
rows=[json.loads(x) for x in open(sys.argv[1])]
bins=[r for r in rows if r.get('reason')=='compiler-artifact' and r.get('target',{}).get('name')=='d0_probe' and r.get('executable')]
assert len(bins)==1 and not bins[0]['fresh']
assert pathlib.Path(bins[0]['executable']).resolve()==pathlib.Path(sys.argv[2],'release/examples/d0_probe').resolve()
PY
    cp "$target/release/examples/d0_probe" "$T/bin/$arm-$kind"
  done
  (cd "$wd"; export CARGO_TARGET_DIR="$T/target-$arm-plain" CARGO_BUILD_BUILD_DIR="$T/build-$arm-plain"
   cargo test --locked --release --all-features --lib 'security::usm::tests::' -- --test-threads=1
   cargo test --locked --release --all-features --test v3_manager -- --test-threads=1) | tee "$T/evidence/functional-$arm.log"
  grep -q 'shared_adopt_and_wrap_emit_only_complete_owned_snapshots ... ok' "$T/evidence/functional-$arm.log"
  (cd "$wd"; export CARGO_TARGET_DIR="$T/target-$arm-plain" CARGO_BUILD_BUILD_DIR="$T/build-$arm-plain"; TSNMP_SNMPD=1 cargo test --locked --release --all-features --test conformance_snmpd conformance_v3_ -- --ignored --show-output --test-threads=1) 2>&1 | tee "$T/evidence/interop-$arm.log"
  grep -Fq "v3 authNoPriv matrix passed against live snmpd" "$T/evidence/interop-$arm.log"
  grep -Fq "v3 authPriv matrix passed against live snmpd" "$T/evidence/interop-$arm.log"
  taskset -c "$cpu" "$T/bin/$arm-plain" clock | tee "$T/evidence/rust-clock-$arm.txt"
  "$T/bin/$arm-plain" wire > "$T/oracle-$arm.bin"
done
cmp "$T/oracle-A.bin" "$T/oracle-B.bin"
python3 - "$T/oracle-A.bin" <<'PY'
import pathlib,sys
s=pathlib.Path(sys.argv[1]).read_bytes(); i=0; count=0
while i < len(s):
 n=int.from_bytes(s[i:i+4],'big'); assert 0<n<=65535; i+=4+n; count+=1
assert i==len(s) and count==80
print("deterministic synthetic wire oracle: 80/80 message bytes identical (no packets logged)")
PY
cmp "$T/evidence/probe-A.sha" "$T/evidence/probe-B.sha"
sha256sum "$T"/bin/* | tee "$T/evidence/bin.sha"
test "$(cut -d' ' -f1 "$T/evidence/bin.sha" | sort -u | wc -l)" -eq 4
python3 .github/research/d2/pairs.py "$T/bin" "$T/evidence" "$cpu"
