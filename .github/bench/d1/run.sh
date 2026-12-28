#!/usr/bin/env bash
set -euo pipefail
D0=78f99d54217e376fb7842084e73c8ec52754b2bb
C=eeee5b428b24ab9cc4600549ca6fc2f62a11c751
B=$(git rev-parse "$C^")
T="$RUNNER_TEMP/d1"
mkdir -p "$T/evidence" "$T/bin"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
git merge-base --is-ancestor "$C" HEAD
test -z "$(git diff --name-only "$C" HEAD -- src benches Cargo.toml Cargo.lock .github/bench/stage-d .github/bench/d1/extend_probe.py .github/bench/d1/pairs.py)"
test "$(git rev-parse "$B^")" = "$D0"
test "$(git diff --name-only "$B" "$C")" = src/security/usm/mod.rs
test -z "$(git diff "$D0" "$B" -- src/security/usm/mod.rs Cargo.lock .github/bench/stage-d)"
printf 'D0 %s\nA %s\nB %s\n' "$D0" "$B" "$C" | tee "$T/evidence/arms.txt"
rustc -Vv | tee "$T/evidence/rustc.txt"
lscpu > "$T/evidence/cpu.txt"
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
printf '%s\n' "$cpu" | tee "$T/evidence/pinned-cpu.txt"
for arm in A B; do
  ref="$B"; if [[ "$arm" = B ]]; then ref="$C"; fi
  wd="$T/src-$arm"; git worktree add --quiet --detach "$wd" "$ref"
  (cd "$wd" && git rev-parse HEAD &&
   sha256sum src/security/usm/mod.rs src/security/usm/tests.rs Cargo.lock .github/bench/stage-d/{probe,alloc,plain}.rs) | tee "$T/evidence/inputs-$arm.txt"
  python3 - "$wd" "$arm" <<'PY'
import pathlib,sys
wd,arm=pathlib.Path(sys.argv[1]),sys.argv[2]
mod=(wd/'src/security/usm/mod.rs').read_text().split('fn parse_discovery_response')[1].split('// ── engine selection')[0]
assert ('let view = decode_v3_message_ref(data)' in mod)==(arm=='B')
assert ('decode_scoped_pdu_ref(view.msg_data_bytes)' in mod)==(arm=='B')
PY
  mkdir -p "$wd/examples/d0"
  python3 .github/bench/d1/extend_probe.py "$wd"
  sha256sum "$wd/examples/d0_probe.rs" | cut -d' ' -f1 > "$T/evidence/probe-$arm.sha"
  kinds=(plain alloc)
  if [[ "${D1_TAIL_ONLY:-0}" = 1 ]]; then kinds=(plain); fi
  for kind in "${kinds[@]}"; do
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
   cargo test --locked --release --all-features --lib 'security::usm::tests::' -- --test-threads=1
   cargo test --locked --release --all-features --test v3_manager -- --test-threads=1) | tee "$T/evidence/functional-$arm.log"
done
cmp "$T/evidence/probe-A.sha" "$T/evidence/probe-B.sha"
sha256sum "$T"/bin/* | tee "$T/evidence/bin.sha"
if [[ "${D1_TAIL_ONLY:-0}" = 1 ]]; then
  test "$(cut -d' ' -f1 "$T/evidence/bin.sha" | sort -u | wc -l)" -eq 2
  python3 .github/bench/d1/tails.py "$T/bin" "$T/evidence" "$cpu"
else
  test "$(cut -d' ' -f1 "$T/evidence/bin.sha" | sort -u | wc -l)" -eq 4
  python3 .github/bench/d1/pairs.py "$T/bin" "$T/evidence" "$cpu"
fi
