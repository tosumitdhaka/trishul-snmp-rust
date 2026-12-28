#!/usr/bin/env bash
set -euo pipefail
D3=be8ae6d072de10ea6a0dbaa9ec55dde330cd7694
B=51cb8bccea755d7f4151c0446eb89bf5d15374a4
C=980ea27b1db3fff2c456f6ea00a1b85043f23444
T="$RUNNER_TEMP/d4"
mkdir -p "$T/evidence" "$T/bin"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
git merge-base --is-ancestor "$C" HEAD
test -z "$(git diff --name-only "$C" HEAD -- src benches Cargo.toml Cargo.lock .github/bench/stage-d)"
test "$(git rev-parse "$B^")" = "$D3"
test "$(git diff --name-only "$B" "$C")" = "$(printf '%s\n' src/codec/v3.rs src/security/usm/mod.rs)"
test "$(git rev-parse "$C^")" = "$B"
test -z "$(git diff "$D3" "$B" -- Cargo.toml Cargo.lock benches .github/bench/stage-d)"
printf 'D3 %s\nA %s\nB %s\n' "$D3" "$B" "$C" | tee "$T/evidence/arms.txt"
rustc -Vv | tee "$T/evidence/rustc.txt"
lscpu > "$T/evidence/cpu.txt"
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
printf '%s\n' "$cpu" | tee "$T/evidence/pinned-cpu.txt"
for arm in A B; do
  ref="$B"; if [[ "$arm" = B ]]; then ref="$C"; fi
  wd="$T/src-$arm"; git worktree add --quiet --detach "$wd" "$ref"
  (cd "$wd" && git rev-parse HEAD &&
   sha256sum src/codec/v3.rs src/security/usm/mod.rs src/security/usm/engine.rs Cargo.lock .github/bench/stage-d/{probe,alloc,plain}.rs) | tee "$T/evidence/inputs-$arm.txt"
  for file in src/codec/v3.rs src/security/usm/mod.rs; do
    test "$(git -C "$wd" hash-object "$file")" = "$(git rev-parse "$ref:$file")"
    test "$(git rev-parse "$B:$file")" != "$(git rev-parse "$C:$file")"
  done
  mkdir -p "$wd/examples/d0"
  cp .github/bench/d4/probe.rs "$wd/examples/d0_probe.rs"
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
   cargo test --locked --release --all-features --lib 'codec::v3' -- --test-threads=1
   cargo test --locked --release --all-features --lib 'security::usm' -- --test-threads=1
   cargo test --locked --release --all-features --test v3_manager -- --test-threads=1) | tee "$T/evidence/functional-$arm.log"
  grep -F 'plaintext_modes_match_owning_wire_at_actual_ber_boundaries ... ok' "$T/evidence/functional-$arm.log" >/dev/null
  "$T/bin/$arm-plain" wire > "$T/oracle-$arm.bin"
done
cmp "$T/oracle-A.bin" "$T/oracle-B.bin"
python3 - "$T/oracle-A.bin" <<'PY'
import pathlib,sys
# Independently walk just these encoder-produced validation frames. No packet or credential logs.
def tlv(w,i,end):
 assert i+2<=end
 tag=w[i]; k=w[i+1]; p=i+2
 if k&128:
  z=k&127; assert 1<=z<=4 and p+z<=end and w[p]!=0
  n=int.from_bytes(w[p:p+z],'big'); assert n>=128; p+=z
 else: n=k
 assert p+n<=end
 return tag,p,p+n
def kids(w,p,end):
 v=[]
 while p<end:
  x=tlv(w,p,end); v.append(x); p=x[2]
 assert p==end; return v
s=pathlib.Path(sys.argv[1]).read_bytes(); i=0; count=0; kinds=set()
seen={x:set() for x in ('outer','scoped','pdu')}; modes=set()
while i<len(s):
 assert i+8<=len(s)
 n=int.from_bytes(s[i:i+4],'big'); auth=int.from_bytes(s[i+4:i+8],'big')
 assert 0<n<=65535 and i+8+n<=len(s)
 w=s[i+8:i+8+n]; i+=8+n; count+=1
 t,p,e=tlv(w,0,len(w)); assert t==0x30 and e==len(w)
 seen['outer'].add(e-p); ver,h,sp,sc=kids(w,p,e)
 assert (ver[0],h[0],sp[0])==(2,0x30,4)
 hdr=kids(w,h[1],h[2]); assert [x[0] for x in hdr]==[2,2,4,2] and hdr[2][2]-hdr[2][1]==1
 flag=w[hdr[2][1]]; modes.add(flag&3)
 us=tlv(w,sp[1],sp[2]); assert us[0]==0x30 and us[2]==sp[2]
 f=kids(w,us[1],us[2]); assert [v[0] for v in f]==[4,2,2,4,4,4]
 assert f[4][1]==auth and bool(f[4][2]-auth)==bool(flag&1)
 if flag&2:
  assert sc[0]==4
 else:
  assert sc[0]==0x30; seen['scoped'].add(sc[2]-sc[1])
  eng,ctx,pdu=kids(w,sc[1],sc[2]); assert eng[0]==ctx[0]==4
  kinds.add(pdu[0]); seen['pdu'].add(pdu[2]-pdu[1])
assert i==len(s) and count==690 and kinds=={0xa0,0xa2,0xa6,0xa7,0xa8} and modes=={0,1,3}
for label,values in seen.items():
 assert {127,128,255,256}<=values, (label,sorted({127,128,255,256}-values))
print("690 paired wire frames identical; independent auth offsets and exact 127/128/255/256 content lengths at outer, scoped, and PDU checked; no packets retained")
PY
cmp "$T/evidence/probe-A.sha" "$T/evidence/probe-B.sha"
sha256sum "$T"/bin/* | tee "$T/evidence/bin.sha"
test "$(cut -d' ' -f1 "$T/evidence/bin.sha" | sort -u | wc -l)" -eq 4
python3 .github/bench/d4/pairs.py "$T/bin" "$T/evidence" "$cpu"
