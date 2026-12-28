#!/usr/bin/env bash
set -euo pipefail
A=78f99d54217e376fb7842084e73c8ec52754b2bb
B=ecc2d845edc726485ad6cb378a7eed204cfadd15
ACCEPT=be8ae6d072de10ea6a0dbaa9ec55dde330cd7694
PROBE=28d6617c868985658610bffef69e00bb4c5e1d39
T="$RUNNER_TEMP/d-combined"
mkdir -p "$T/evidence" "$T/bin"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
git merge-base --is-ancestor "$A" "$B"
git merge-base --is-ancestor "$B" HEAD
test -z "$(git diff --name-only "$B" HEAD -- src benches crates Cargo.lock Cargo.toml .github/bench/stage-d)"
# Reject any unaccounted-for runtime/config change and specifically any surviving D4 fusion.
test -z "$(git diff --name-only "$A" "$B" -- Cargo.lock Cargo.toml crates benches .github/bench/stage-d src/codec)"
test "$(git diff --name-only "$A" "$B" -- src | LC_ALL=C sort)" = "$(printf '%s\n' src/security/usm/engine.rs src/security/usm/engine/ku_cache_tests.rs src/security/usm/mod.rs src/security/usm/tests.rs src/security/usm/tests/plaintext_oracle.rs | LC_ALL=C sort)"
for f in src/codec/v3.rs src/security/usm/{engine,mod}.rs; do
 test "$(git rev-parse "$ACCEPT:$f")" = "$(git rev-parse "$B:$f")"
done
test "$(git rev-parse "$PROBE:.github/bench/d3/probe.rs")" = 6f08c87c817c37233e1c94ce9f9bffd8d903d4e3
git show "$PROBE:.github/bench/d3/probe.rs" > "$T/probe.rs"
printf 'baseline %s\nretained %s\naccepted D3 %s\nprobe revision %s\ninstrumentation %s\n' "$A" "$B" "$ACCEPT" "$PROBE" "$GITHUB_SHA" | tee "$T/evidence/arms.txt"
rustc -Vv | tee "$T/evidence/rustc.txt"; cargo -V | tee -a "$T/evidence/rustc.txt"
lscpu > "$T/evidence/cpu.txt"; uname -a > "$T/evidence/os.txt"
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
printf 'single CPU %s\n' "$cpu" | tee "$T/evidence/affinity.txt"
for arm in A B; do
 ref="$A"; if [[ "$arm" == B ]]; then ref="$B"; fi
 wd="$T/src-$arm"; git worktree add --quiet --detach "$wd" "$ref"
 (cd "$wd"; test "$(git rev-parse HEAD)" = "$ref"; test -z "$(git status --porcelain)";
  git rev-parse HEAD; sha256sum src/codec/v3.rs src/security/usm/{engine,mod}.rs Cargo.lock Cargo.toml benches/support/usm_fixture.rs .github/bench/stage-d/{alloc,plain}.rs) | tee "$T/evidence/original-$arm.txt"
 python3 - "$wd" "$arm" <<'PY'
from pathlib import Path
import sys
wd=Path(sys.argv[1]); cand=sys.argv[2]=='B'
m=(wd/'src/security/usm/mod.rs').read_text()
e=(wd/'src/security/usm/engine.rs').read_text()
q=m.split('fn parse_discovery_response(',1)[1].split('if view.msg_id',1)[0]
assert ('decode_v3_message_ref(data)' in q)==cand
assert ('peer_id.get_mut(..id.len())' in m)==cand
assert ('let query: &dyn KuKeyRef' in e)==cand
PY
 mkdir -p "$wd/examples/d0"
 cp "$T/probe.rs" "$wd/examples/d0_probe.rs"
 # Produce BOTH benchmark executables before any test-only worktree overlay.
 for kind in plain alloc; do
  target="$T/target-$arm-$kind"; build="$T/build-$arm-$kind"
  test ! -e "$target"; test ! -e "$build"
  cp "$wd/.github/bench/stage-d/$kind.rs" "$wd/examples/d0/counter.rs"
  (cd "$wd"; test -z "$(git diff --name-only -- src benches Cargo.lock Cargo.toml)";
   CARGO_TARGET_DIR="$target" CARGO_BUILD_BUILD_DIR="$build" cargo build --locked --release --all-features --example d0_probe --message-format=json > "$T/$arm-$kind.jsonl")
  python3 - "$T/$arm-$kind.jsonl" "$target" "$wd" <<'PY'
import json,pathlib,sys
rows=(json.loads(x) for x in open(sys.argv[1]))
bins=[r for r in rows if r.get('reason')=='compiler-artifact' and r.get('target',{}).get('name')=='d0_probe' and r.get('executable')]
assert len(bins)==1 and not bins[0]['fresh']
assert pathlib.Path(bins[0]['executable']).resolve()==pathlib.Path(sys.argv[2],'release/examples/d0_probe').resolve()
assert pathlib.Path(bins[0]['target']['src_path']).resolve()==pathlib.Path(sys.argv[3],'examples/d0_probe.rs').resolve()
PY
  cp "$target/release/examples/d0_probe" "$T/bin/$arm-$kind"
 done
 "$T/bin/$arm-plain" wire > "$T/wire-$arm.bin"
 # Use the exact same retained D1/D2/D3/D4 contract tests on both arms.
 # For D0 only, append the test-only module registration (not a runtime change).
 for f in src/security/usm/tests.rs src/security/usm/tests/plaintext_oracle.rs src/security/usm/engine/ku_cache_tests.rs; do
  mkdir -p "$(dirname "$wd/$f")"; git show "$B:$f" > "$wd/$f"
 done
 if [[ "$arm" == A ]]; then
  ! grep -q '^mod ku_cache_tests;' "$wd/src/security/usm/engine.rs"
  printf '\n#[cfg(test)]\nmod ku_cache_tests;\n' >> "$wd/src/security/usm/engine.rs"
 fi
 test "$(grep -c '^mod ku_cache_tests;' "$wd/src/security/usm/engine.rs")" = 1
 (cd "$wd"; sha256sum src/security/usm/tests.rs src/security/usm/tests/plaintext_oracle.rs src/security/usm/engine/ku_cache_tests.rs) > "$T/evidence/test-inputs-$arm.txt"
 (cd "$wd"; export CARGO_TARGET_DIR="$T/target-$arm-plain" CARGO_BUILD_BUILD_DIR="$T/build-$arm-plain";
  cargo test --locked --release --all-features --lib 'codec::v3' -- --test-threads=1
  cargo test --locked --release --all-features --lib 'security::usm' -- --test-threads=1
  cargo test --locked --release --all-features --test v3_manager -- --test-threads=1) | tee "$T/evidence/functional-$arm.log"
 for name in discovery_owns_accepted_state_and_preserves_it_on_rejection outbound_peer_snapshot_preserves_owned_ids_and_clone_isolation shared_hit_preserves_protocol_boundaries_fifo_and_returned_ownership shared_parallel_first_use_inserts_once_per_key plaintext_modes_match_owning_wire_at_actual_ber_boundaries; do
  grep -F "$name ... ok" "$T/evidence/functional-$arm.log" >/dev/null
 done
done
cmp "$T/evidence/test-inputs-A.txt" "$T/evidence/test-inputs-B.txt"
cmp "$T/wire-A.bin" "$T/wire-B.bin"
python3 - "$T/wire-A.bin" <<'PY'
from pathlib import Path
import sys
s=Path(sys.argv[1]).read_bytes(); i=n=0
while i<len(s):
 assert i+4<=len(s); w=int.from_bytes(s[i:i+4],'big'); assert 0<w<=65535 and i+4+w<=len(s); i+=4+w; n+=1
assert i==len(s) and n==80
print('80 cross-revision deterministic frames byte-identical, plus the retained BER/auth-offset oracle ran and passed on both arms; no packet data retained')
PY
sha256sum "$T"/bin/* | tee "$T/evidence/bin.sha"
test "$(cut -d' ' -f1 "$T/evidence/bin.sha" | sort -u | wc -l)" -eq 4
python3 .github/bench/d-combined/pairs.py "$T/bin" "$T/evidence" "$cpu"
