#!/usr/bin/env bash
# Detached comparator only. Neither release worktree is modified by allocator accounting.
set -euo pipefail
: "${KIT:?}" "${ARM_ROOT:?}" "${OUT:?}" "${ARM:?}" "${VERSION:?}"
case "$ARM:$VERSION" in
  A:0.2.4) sha=d2575091c4f7c177a517e21a93382eb16eb275a8 ;;
  B:0.2.5) sha=f9951914d39587fa48edd74e23dd62051d93325b ;;
  *) echo "unknown wheel source arm" >&2; exit 1 ;;
esac
test "$(git -C "$ARM_ROOT" rev-parse HEAD)" = "$sha"
mkdir -p "$OUT/python-physical" "$OUT/py-logs"
export CARGO_INCREMENTAL=0
python3 -m venv "$OUT/py-builder"
PY="$OUT/py-builder/bin/python"
if [[ -z "${MATURIN_BIN:-}" ]]; then
  "$PY" -m pip --disable-pip-version-check install --only-binary=:all: --no-deps maturin==1.17.2
  MATURIN_BIN="$OUT/py-builder/bin/maturin"
fi
"$MATURIN_BIN" --version | tee "$OUT/py-logs/maturin.txt"
"$PY" -VV | tee "$OUT/py-logs/interpreter.txt"
COUNT="$OUT/python-physical/count-src"
mkdir "$COUNT"
git -C "$ARM_ROOT" archive "$sha" | tar -x -C "$COUNT"
locked=crates/trishul-snmp-py/Cargo.lock
binding=crates/trishul-snmp-py/src/lib.rs
cmp "$ARM_ROOT/$locked" "$COUNT/$locked"
cmp "$ARM_ROOT/$binding" "$COUNT/$binding"
"$PY" "$KIT/python_overlay.py" "$COUNT/crates/trishul-snmp-py" "$KIT/python_counter.rs"
cmp "$ARM_ROOT/$binding" "$COUNT/crates/trishul-snmp-py/src/binding.rs"
for mode in time count; do
  src="$ARM_ROOT"; [[ "$mode" = time ]] || src="$COUNT"
  export CARGO_TARGET_DIR="$OUT/python-physical/target-$mode" CARGO_BUILD_BUILD_DIR="$OUT/python-physical/build-$mode"
  export PYO3_PYTHON="$PY"
  dst="$OUT/python-physical/wheel-$mode"
  mkdir "$dst"
  cd "$src"
  "$MATURIN_BIN" build --release --locked --manifest-path crates/trishul-snmp-py/Cargo.toml --interpreter "$PY" --out "$dst"
  cmp "$ARM_ROOT/$locked" "$COUNT/$locked"
  shopt -s nullglob
  wheels=("$dst"/*.whl)
  test "${#wheels[@]}" -eq 1
  whl="${wheels[0]}"
  [[ "$(basename "$whl")" == "trishul_snmp_rust-$VERSION-cp310-abi3-"*.whl ]]
  python3 -m venv "$OUT/py-$mode"
  p="$OUT/py-$mode/bin/python"
  cd "$OUT"
  "$p" -I -m pip install --disable-pip-version-check --no-index --no-deps "$whl"
  "$p" -I "$KIT/python_probe.py" identify 0 | tee "$OUT/py-logs/identity-$mode.json"
  "$PY" - "$OUT/py-logs/identity-$mode.json" "$VERSION" "$mode" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["version"]==sys.argv[2] and r["counting"]==(sys.argv[3]=="count"),r
PY
  sha256sum "$whl" > "$OUT/py-logs/wheel-$mode.sha256"
  # Only isolated caches owned by this one disposable benchmark build.
  case "$(realpath "$OUT/python-physical")" in "$(realpath "${RUNNER_TEMP:?}")"/*) ;; *) echo 'refusing to clean paths outside runner temp' >&2; exit 1 ;; esac
  for disposable in "$OUT/python-physical/target-$mode" "$OUT/python-physical/build-$mode"; do
    if [[ -e "$disposable" ]]; then
      test ! -L "$disposable"
      test "$(dirname "$(realpath "$disposable")")" = "$(realpath "$OUT/python-physical")"
      rm -rf -- "$disposable"
    fi
  done
done
git -C "$ARM_ROOT" diff --exit-code -- "$locked" "$binding"
