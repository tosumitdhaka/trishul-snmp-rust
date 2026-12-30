#!/usr/bin/env bash
set -euo pipefail
A=a231b29864409f54e9d66536879140e763fc143b
B=99b851a22a2d158eebb238d5ecc543a72c962e09
ROOT=9a6a9eea29a91f447006821fc173e06c7259b146
CONTROL=78f99d54217e376fb7842084e73c8ec52754b2bb
T="$RUNNER_TEMP/d1-research"
mkdir -p "$T/evidence" "$T/bin"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$GITHUB_REF_NAME" = "research/d1-discovery-regression-dec30"
test "$(git rev-parse "$A^")" = "$ROOT"
test "$(git rev-parse "$B^")" = "$A"
test "$(git rev-parse HEAD^)" = "$B"
test "$(git diff --name-only "$A" "$B")" = src/security/usm/mod.rs
test "$(git rev-parse "$A:src/security/usm/mod.rs")" = 6ad8747dee58a24de1ee600354350ad7af6e7095
test "$(git rev-parse "$B:src/security/usm/mod.rs")" = b6958b837d5ee648d17763f73e20661e1017b2a9
test -z "$(git diff --name-only "$B" HEAD -- src crates benches tests Cargo.toml Cargo.lock)"
test "$(git rev-parse "$CONTROL:.github/bench/stage-d/plain.rs")" = 7f0f20754a5620fe0d7147d405e6b5f4ccd30fbd
test "$(git rev-parse "$CONTROL:.github/bench/stage-d/alloc.rs")" = 43a5756df61fcb5822888ad2babec61fdc2cbeb0
printf 'frozen baseline %s\nA %s\nB %s\ninstrumentation %s\n' "$ROOT" "$A" "$B" "$GITHUB_SHA" | tee "$T/evidence/arms.txt"
rustc -Vv | tee "$T/evidence/rustc.txt"; cargo -V >> "$T/evidence/rustc.txt"
lscpu > "$T/evidence/cpu.txt"; uname -a > "$T/evidence/os.txt"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
echo "$cpu" | tee "$T/evidence/cpu-affinity.txt"
for f in /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max "/sys/devices/system/cpu/cpu$cpu/cpufreq/scaling_governor"; do
 if test -r "$f"; then printf '%s: ' "$f"; cat "$f"; else echo "$f: unavailable"; fi
done > "$T/evidence/runner-limits.txt"
for arm in A B; do
  if test "$arm" = A; then ref="$A"; else ref="$B"; fi
  wd="$T/src-$arm"; git worktree add --quiet --detach "$wd" "$ref"
  (cd "$wd"; test "$(git rev-parse HEAD)" = "$ref"; test -z "$(git status --porcelain)"; sha256sum Cargo.toml Cargo.lock src/codec/v3.rs src/security/usm/{engine,mod,tests}.rs tests/v3_manager.rs benches/support/usm_fixture.rs) | tee "$T/evidence/source-$arm.txt"
  mkdir -p "$wd/examples/d0"; cp .github/research/d1/probe.rs "$wd/examples/d0_probe.rs"
  for kind in plain alloc; do
    target="$T/target-$arm-$kind"; build="$T/build-$arm-$kind"; test ! -e "$target"; test ! -e "$build"
    git show "$CONTROL:.github/bench/stage-d/$kind.rs" > "$wd/examples/d0/counter.rs"
    (cd "$wd"; test -z "$(git diff --name-only -- src benches tests crates Cargo.toml Cargo.lock)"; CARGO_TARGET_DIR="$target" CARGO_BUILD_BUILD_DIR="$build" cargo build --locked --release --all-features --example d0_probe --message-format=json > "$T/$arm-$kind.jsonl")
    python3 - "$T/$arm-$kind.jsonl" "$target" "$wd" <<'PY'
from pathlib import Path
import sys,json
f,t,w=sys.argv[1:]; b=[r for r in map(json.loads,open(f)) if r.get('reason')=='compiler-artifact' and r.get('target',{}).get('name')=='d0_probe' and r.get('executable')]
assert len(b)==1 and not b[0]['fresh']
assert Path(b[0]['target']['src_path']).resolve()==Path(w,'examples/d0_probe.rs').resolve()
assert Path(b[0]['executable']).resolve()==Path(t,'release/examples/d0_probe').resolve()
PY
    cp "$target/release/examples/d0_probe" "$T/bin/$arm-$kind"
  done
  "$T/bin/$arm-plain" wire > "$T/wire-$arm.bin"
  (cd "$wd"; export CARGO_TARGET_DIR="$T/target-$arm-plain" CARGO_BUILD_BUILD_DIR="$T/build-$arm-plain"; cargo test --locked --release --all-features --lib 'codec::v3' -- --test-threads=1; cargo test --locked --release --all-features --lib 'security::usm' -- --test-threads=1; cargo test --locked --release --all-features --test v3_manager -- --test-threads=1) | tee "$T/evidence/functional-$arm.log"
  for name in discovery_retains_authoritative_id_not_scoped_context_at_both_bounds explicit_rediscovery_clears_old_state_when_exchange_fails simultaneous_cold_connections_use_independent_transports_to_the_same_peer; do grep -F "$name ... ok" "$T/evidence/functional-$arm.log"; done
  for panel in fleet-same fleet-distinct; do
    taskset -c "$cpu" "$T/bin/$arm-plain" "$panel" auth 16 256 > "$T/fleet.json"
    python3 - "$T/fleet.json" "$panel" <<'PY'
import json,sys
r=json.load(open(sys.argv[1])); assert r['panel']==sys.argv[2] and r['validated']==256 and r['expected_replies']==260 and r['validation_failures']==0
print(sys.argv[2]+': two sessions, 256 matched application GETs, 260 total successful replies, checked peer slots and zero dispatcher drops')
PY
  done | tee "$T/evidence/fleet-$arm.txt"
done
cmp "$T/wire-A.bin" "$T/wire-B.bin"
python3 - "$T/wire-A.bin" <<'PY' | tee "$T/evidence/wire.txt"
from pathlib import Path
import sys
s=Path(sys.argv[1]).read_bytes();i=n=0
while i<len(s):
 assert i+4<=len(s);w=int.from_bytes(s[i:i+4],'big');assert 0<w<=65535 and i+4+w<=len(s);i+=4+w;n+=1
assert i==len(s) and n==80
print('80 synthetic frames identical; packet contents not retained.')
PY
sha256sum "$T"/bin/* | tee "$T/evidence/binaries.sha"; test "$(cut -d' ' -f1 "$T/evidence/binaries.sha"|sort -u|wc -l)" -eq 4
sha256sum .github/research/d1/{probe.rs,grid.py,run.sh} > "$T/evidence/drivers.sha"
python3 .github/research/d1/grid.py "$T/bin" "$T/evidence" "$cpu"
