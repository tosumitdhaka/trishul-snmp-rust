#!/usr/bin/env bash
set -euo pipefail
: "${KIT:?}" "${ARM_ROOT:?}" "${OUT:?}" "${ARM:?}" "${VERSION:?}"
KIT="$(realpath "$KIT")"; ARM_ROOT="$(realpath "$ARM_ROOT")"; mkdir -p "$OUT"; OUT="$(realpath "$OUT")"
BASE='d2575091c4f7c177a517e21a93382eb16eb275a8'
CAND='f9951914d39587fa48edd74e23dd62051d93325b'
case "$ARM:$VERSION" in A:0.2.4) EXPECT="$BASE";; B:0.2.5) EXPECT="$CAND";; *) echo 'bad arm/version' >&2; exit 1;; esac
cd "$ARM_ROOT"
test "$(git rev-parse HEAD)" = "$EXPECT"
# Only the two detached disposable source trees may be used; tracked code/manifest/lock untouched.
git diff --quiet "$EXPECT" -- .; git diff --cached --quiet "$EXPECT" -- .
test -f Cargo.lock; test ! -e src/bin/rbprobe.rs
trap 'rm -f "$ARM_ROOT/src/bin/rbprobe.rs"' EXIT
export RB_VERSION="$VERSION" RB_COMPILED_SHA="$EXPECT" RB_KIT_ABS="$KIT"
sha256sum Cargo.toml Cargo.lock "$KIT/native.rs" "$KIT/native_counter.rs" "$KIT/native_time_prefix.rs" "$KIT/mib_fixture.rs" > "$OUT/native-input.sha256"
# Source files in kit are common frozen bytes. Fixture must coincide with the known v0.2.5 source (allow final-LF normalization by transport).
git show "$CAND:benches/support/mib_fixture.rs" > "$OUT/expected-fixture.rs"
python3 - "$KIT/mib_fixture.rs" "$OUT/expected-fixture.rs" <<'PY'
import pathlib,sys
a,b=(pathlib.Path(x).read_bytes().rstrip(b'\n') for x in sys.argv[1:]); assert a==b
PY
for flavor in time count; do
    prefix="$KIT/native_time_prefix.rs"; if [[ "$flavor" == count ]]; then prefix="$KIT/native_counter.rs"; fi
    cat "$prefix" "$KIT/native.rs" > src/bin/rbprobe.rs
    cp src/bin/rbprobe.rs "$OUT/native-$flavor.rs"
    export CARGO_TARGET_DIR="$OUT/native-target-$flavor" CARGO_BUILD_BUILD_DIR="$OUT/native-build-$flavor"
    test ! -e "$CARGO_TARGET_DIR"; test ! -e "$CARGO_BUILD_BUILD_DIR"
    cargo build --release --locked --all-features -p trishul-snmp --bin rbprobe --message-format=json-render-diagnostics > "$OUT/native-$flavor-build.jsonl"
    python3 - "$OUT/native-$flavor-build.jsonl" "$OUT/native-$flavor" "$ARM_ROOT" "$VERSION" "$CARGO_TARGET_DIR" <<'PY'
import json,pathlib,sys,shutil
log,out,root,ver,target=sys.argv[1:]
rows=[json.loads(l) for l in open(log) if l.startswith('{')]
a=[x for x in rows if x.get('reason')=='compiler-artifact' and x['target']['name']=='rbprobe' and x.get('executable')]
assert len(a)==1 and not a[0]['fresh'], a
x=a[0]; resolved=lambda p: pathlib.Path(p).resolve()
assert resolved(x['manifest_path'])==resolved(root)/'Cargo.toml'
assert resolved(x['target']['src_path'])==resolved(root)/'src/bin/rbprobe.rs'
assert resolved(x['executable']).is_relative_to(resolved(target))
shutil.copy2(x['executable'],out)
PY
    "$OUT/native-$flavor" --identity | tee "$OUT/native-$flavor.identity"
    python3 - "$OUT/native-$flavor.identity" "$flavor" "$EXPECT" "$VERSION" <<'PY'
import json,sys
f,k,s,v=sys.argv[1:]; a=json.load(open(f)); assert a=={'source':s,'version':v,'counting':k=='count'},a
PY
    sha256sum "$OUT/native-$flavor" >>"$OUT/native-artifact.sha256"
    python3 - "$CARGO_TARGET_DIR" "$CARGO_BUILD_BUILD_DIR" "$OUT" <<'PY'
import pathlib,shutil,sys
for p in map(pathlib.Path,sys.argv[1:3]):
    assert p.resolve().parent==pathlib.Path(sys.argv[3]).resolve() and p.name.startswith(("native-target-","native-build-"));shutil.rmtree(p,ignore_errors=True)
PY
done
git diff --quiet "$EXPECT" -- .; git diff --cached --quiet "$EXPECT" -- .
