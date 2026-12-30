#!/usr/bin/env bash
set -euo pipefail
A=9a6a9eea29a91f447006821fc173e06c7259b146
B=8b33a269a2a0687b480b45a6075ddd063992b7fe
COMMON=fcfc01f56e08a943af612733fd0304effa44cd43
HIST=28d6617c868985658610bffef69e00bb4c5e1d39
T="$RUNNER_TEMP/d3-dec30"
E="$T/evidence"
ROOT="$PWD"
D=".github/research/d3"
mkdir -p "$E/traces" "$T/bin"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(git rev-parse "$B^")" = c56880b092007ea30ec3ad6c2a9208985eb1c661
test "$(git rev-parse "$B^^")" = "$COMMON"
test "$(git rev-parse "$COMMON^")" = "$A"
test "$(git diff --name-only "$A" "$B" | sort)" = "$(printf '%s\n' src/security/usm/engine.rs src/security/usm/engine/ku_cache_tests.rs | sort)"
test "$(git rev-parse "$A:src/security/usm/engine.rs")" = 5caf0b97fac3de26a91164fd94f22a5694e61bcd
test "$(git rev-parse "$B:src/security/usm/engine.rs")" = c30ab8ce7a4082226570fdb7b1a6508607c1820b
test -z "$(git diff --name-only "$B" HEAD -- src crates benches Cargo.toml Cargo.lock)"
printf 'baseline %s\ncommon-tests %s\ncandidate %s\ndriver %s\nallocator donor %s\n' "$A" "$COMMON" "$B" "$GITHUB_SHA" "$HIST" > "$E/revisions.txt"
{
 uname -a; rustc -Vv; cargo -V; lscpu; readlink /proc/self/ns/pid
 for file in /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max; do test ! -r "$file" || cat "$file"; done
} > "$E/runner.txt"
sha256sum "$D"/* > "$E/harness.sha"
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
printf '%s\n' "$cpu" > "$E/pinned-cpu.txt"
for arm in A B; do
 ref="$A"; if [[ "$arm" == B ]];then ref="$B";fi
 wd="$T/src-$arm"; git worktree add --quiet --detach "$wd" "$ref"
 (
 cd "$wd"; git rev-parse HEAD
 sha256sum src/security/usm/engine.rs src/security/usm/mod.rs Cargo.toml Cargo.lock benches/support/usm_fixture.rs
 ) > "$E/inputs-$arm.txt"
 # Common extra tests are overlaid in the baseline test module only; no library production changes.
 if [[ "$arm" == A ]];then git show "$COMMON:src/security/usm/engine/ku_cache_tests.rs" > "$wd/src/security/usm/engine/ku_cache_tests.rs";fi
 mkdir -p "$wd/examples/d0"; cp "$D/probe.rs" "$wd/examples/d0_probe.rs"
 for kind in plain alloc; do
   target="$T/target-$arm-$kind"; build="$T/build-$arm-$kind"
   git show "$HIST:.github/bench/stage-d/$kind.rs" > "$wd/examples/d0/counter.rs"
   (cd "$wd"; export CARGO_TARGET_DIR="$target" CARGO_BUILD_BUILD_DIR="$build"
    cargo build --release --locked --all-features --example d0_probe --message-format=json > "$T/buildlog-$arm-$kind.jsonl")
   python3 - "$T/buildlog-$arm-$kind.jsonl" "$target" <<'PY'
import json, pathlib, sys
art=[r for r in map(json.loads,open(sys.argv[1])) if r.get('reason')=='compiler-artifact' and r.get('target',{}).get('name')=='d0_probe' and r.get('executable')]
assert len(art)==1 and not art[0]['fresh']
assert pathlib.Path(art[0]['executable']).resolve()==pathlib.Path(sys.argv[2],'release/examples/d0_probe').resolve()
PY
   cp "$target/release/examples/d0_probe" "$T/bin/$arm-$kind"
 done
 (cd "$wd"; export CARGO_TARGET_DIR="$T/target-$arm-plain" CARGO_BUILD_BUILD_DIR="$T/build-$arm-plain"
  cargo tree --locked --all-features --format '{p} {f}' | sed "s|$wd|SOURCE|g" > "$E/packages-$arm.txt"
  cargo test --locked --release --all-features --lib 'security::usm' -- --test-threads=1
  cargo test --locked --release --all-features --test v3_manager -- --test-threads=1) > "$E/test-$arm.log" 2>&1 || { tail -n 15 "$E/test-$arm.log"; exit 1; }
 grep 'test result:' "$E/test-$arm.log"
 # Raw deterministic public fixture packets stay in runner tmp outside artifact.
 "$T/bin/$arm-plain" wire > "$T/oracle-$arm.bin"
done
cmp "$E/packages-A.txt" "$E/packages-B.txt"; cmp "$T/oracle-A.bin" "$T/oracle-B.bin"
python3 - "$T/oracle-A.bin" <<'PY' | tee "$E/wire.txt"
import pathlib,sys
b=pathlib.Path(sys.argv[1]).read_bytes();i=count=0
while i<len(b):
 assert i+4<=len(b)
 n=int.from_bytes(b[i:i+4],'big'); assert n and i+4+n<=len(b);i+=4+n;count+=1
assert i==len(b) and count==80
print('80/80 deterministic synthetic messages byte-identical')
PY
sha256sum "$T/bin/"* > "$E/bin.sha"
test "$(cut -d' ' -f1 "$E/bin.sha" | sort -u | wc -l)" -eq 4
python3 "$D/pairs.py" "$T/bin" "$E" "$cpu"
