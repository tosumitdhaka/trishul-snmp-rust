#!/usr/bin/env bash
set -euo pipefail
D2=0e51a39dc8681a98a790c6432ea8e6c025987fd4
C=09390eb3f89ab2ac2a91f11a70c2751c91b83cc0
B=$(git rev-parse "$C^")
T="$RUNNER_TEMP/d3"
mkdir -p "$T/evidence" "$T/bin"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
git merge-base --is-ancestor "$C" HEAD
test -z "$(git diff --name-only "$C" HEAD -- src benches Cargo.toml Cargo.lock .github/bench/stage-d)"
test "$(git rev-parse "$B^")" = "$D2"
test "$(git diff --name-only "$B" "$C")" = src/security/usm/engine.rs
test "$(git rev-parse "$C^")" = 5f861b9029ccb4f2ae8b0986cf06d1ec3677af0f
test -z "$(git diff "$D2" "$B" -- src/security/usm/mod.rs Cargo.lock .github/bench/stage-d)"
printf 'D2 %s\nA %s\nB %s\n' "$D2" "$B" "$C" | tee "$T/evidence/arms.txt"
rustc -Vv | tee "$T/evidence/rustc.txt"
lscpu > "$T/evidence/cpu.txt"
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
printf '%s\n' "$cpu" | tee "$T/evidence/pinned-cpu.txt"
for arm in A B; do
  ref="$B"; if [[ "$arm" = B ]]; then ref="$C"; fi
  wd="$T/src-$arm"; git worktree add --quiet --detach "$wd" "$ref"
  (cd "$wd" && git rev-parse HEAD &&
   sha256sum src/security/usm/engine.rs src/security/usm/engine/ku_cache_tests.rs src/security/usm/mod.rs Cargo.lock .github/bench/stage-d/{probe,alloc,plain}.rs) | tee "$T/evidence/inputs-$arm.txt"
  python3 - "$wd" "$arm" <<'PY'
import pathlib,sys
wd,arm=pathlib.Path(sys.argv[1]),sys.argv[2]
mod=(wd/'src/security/usm/engine.rs').read_text()
assert ('let query: &dyn KuKeyRef' in mod)==(arm=='B')
assert ('type KuCacheKey = (AuthProtocol, KeyMaterial)' in mod)==(arm=='A')
PY
  mkdir -p "$wd/examples/d0"
  cp .github/bench/d3/probe.rs "$wd/examples/d0_probe.rs"
  sha256sum "$wd/examples/d0_probe.rs" | cut -d' ' -f1 > "$T/evidence/probe-$arm.sha"
  for kind in plain alloc; do
    target="$T/target-$arm-$kind"; build="$T/build-$arm-$kind"
    cp "$wd/.github/bench/stage-d/$kind.rs" "$wd/examples/d0/counter.rs"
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
   cargo test --locked --release --all-features --lib 'security::usm' -- --test-threads=1
   cargo test --locked --release --all-features --test v3_manager -- --test-threads=1) | tee "$T/evidence/functional-$arm.log"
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
python3 .github/bench/d3/pairs.py "$T/bin" "$T/evidence" "$cpu"
