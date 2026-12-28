#!/usr/bin/env bash
set -euo pipefail
A=78f99d54217e376fb7842084e73c8ec52754b2bb
B=c2f7ac39a09ac8bf9778abb4d4ca3e06a0c887f3
C=0e51a39dc8681a98a790c6432ea8e6c025987fd4
D=be8ae6d072de10ea6a0dbaa9ec55dde330cd7694
ROLL=ecc2d845edc726485ad6cb378a7eed204cfadd15
PROBE=28d6617c868985658610bffef69e00bb4c5e1d39
T="$RUNNER_TEMP/d-attr"
mkdir -p "$T/bin" "$T/evidence"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
for pair in "$A $B" "$B $C" "$C $D" "$D $ROLL" "$ROLL HEAD"; do git merge-base --is-ancestor $pair; done
test -z "$(git diff --name-only "$A" "$ROLL" -- Cargo.lock Cargo.toml crates benches .github/bench/stage-d src/codec)"
for f in src/codec/v3.rs src/security/usm/{engine,mod}.rs; do test "$(git rev-parse "$ROLL:$f")" = "$(git rev-parse "$D:$f")"; done
test -z "$(git diff --name-only "$ROLL" HEAD -- Cargo.lock Cargo.toml src crates benches .github/bench/stage-d)"
test "$(git rev-parse "$PROBE:.github/bench/d3/probe.rs")" = 6f08c87c817c37233e1c94ce9f9bffd8d903d4e3
git show "$PROBE:.github/bench/d3/probe.rs" > "$T/probe.rs"
python3 - "$T/probe.rs" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); s=p.read_text(); needle='    assert_eq!(cache.len(),entries);\n    for _ in 0..n {'
assert s.count(needle)==1
# Warm the same model, fixture and code path. No new timing output or network target.
s=s.replace(needle,'''    assert_eq!(cache.len(),entries);
    if panel == "wrap" && n == 120000 {
        for _ in 0..2048 {
            let wire = model.wrap_pdu(black_box(&pdu)).unwrap();
            fixture::check(model.unwrap_message(&wire), &pdu);
        }
    }
    for _ in 0..n {''')
p.write_text(s)
PY
sha256sum "$T/probe.rs" | tee "$T/evidence/probe.sha"
rustc -Vv | tee "$T/evidence/rustc.txt"; cargo -V | tee -a "$T/evidence/rustc.txt"
lscpu > "$T/evidence/cpu.txt"; uname -a > "$T/evidence/os.txt"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
echo "$cpu" | tee "$T/evidence/affinity.txt"
for arm in A B C D; do
 ref="${!arm}"; wd="$T/src-$arm"; target="$T/target-$arm"; build="$T/build-$arm"
 git worktree add --quiet --detach "$wd" "$ref"; test ! -e "$target"; test ! -e "$build"
 (cd "$wd"; test "$(git rev-parse HEAD)" = "$ref"; test -z "$(git status --porcelain)"; git rev-parse HEAD
  sha256sum Cargo.toml Cargo.lock src/security/usm/{mod,engine}.rs src/codec/v3.rs benches/support/usm_fixture.rs .github/bench/stage-d/plain.rs) | tee "$T/evidence/source-$arm.txt"
 python3 - "$wd" "$arm" <<'PY'
from pathlib import Path
import sys
wd,arm=Path(sys.argv[1]),sys.argv[2]
m=(wd/'src/security/usm/mod.rs').read_text();e=(wd/'src/security/usm/engine.rs').read_text()
q=m.split('fn parse_discovery_response(',1)[1].split('if view.msg_id',1)[0]
assert ('decode_v3_message_ref(data)' in q)==(arm in 'BCD')
assert ('peer_id.get_mut(..id.len())' in m)==(arm in 'CD')
assert ('let query: &dyn KuKeyRef' in e)==(arm=='D')
PY
 mkdir -p "$wd/examples/d0"; cp "$T/probe.rs" "$wd/examples/d0_probe.rs"; cp "$wd/.github/bench/stage-d/plain.rs" "$wd/examples/d0/counter.rs"
 (cd "$wd"; test -z "$(git diff --name-only -- src benches Cargo.lock Cargo.toml)"; CARGO_TARGET_DIR="$target" CARGO_BUILD_BUILD_DIR="$build" cargo build --locked --release --all-features --example d0_probe --message-format=json > "$T/$arm.jsonl")
 python3 - "$T/$arm.jsonl" "$target" "$wd" <<'PY'
import json,pathlib,sys
f,t,w=sys.argv[1:];rows=[r for r in map(json.loads,open(f)) if r.get('reason')=='compiler-artifact' and r.get('target',{}).get('name')=='d0_probe' and r.get('executable')]
assert len(rows)==1 and not rows[0]['fresh']
assert pathlib.Path(rows[0]['executable']).resolve()==pathlib.Path(t,'release/examples/d0_probe').resolve()
assert pathlib.Path(rows[0]['target']['src_path']).resolve()==pathlib.Path(w,'examples/d0_probe.rs').resolve()
PY
 cp "$target/release/examples/d0_probe" "$T/bin/$arm"; "$T/bin/$arm" wire > "$T/wire-$arm.bin"
 if [[ "$arm" != A ]]; then cmp "$T/wire-A.bin" "$T/wire-$arm.bin"; fi
done
sha256sum "$T"/bin/* | tee "$T/evidence/binaries.sha"
test "$(cut -d' ' -f1 "$T/evidence/binaries.sha" | sort -u | wc -l)" -eq 4
python3 - "$T/wire-A.bin" <<'PY'
from pathlib import Path
import sys
s=Path(sys.argv[1]).read_bytes();i=n=0
while i<len(s):
 assert i+4<=len(s);w=int.from_bytes(s[i:i+4],'big');assert 0<w<=65535 and i+4+w<=len(s);i+=4+w;n+=1
assert i==len(s) and n==80
print('80 synthetic compatibility frames byte-identical across four immutable artifacts; no packet data retained.')
PY
python3 .github/bench/d-attribution/blocks.py "$T/bin" "$T/evidence" "$cpu"
