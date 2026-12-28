#!/usr/bin/env bash
# Temporary #37 formatting evidence only. No live requests, no credentials, no release.
set -euo pipefail
test "$(git rev-parse HEAD)" = "$CAND"
test "$(git rev-parse "$CAND^")" = "$BASE"
diff -u <(printf '%s\n' .github/workflows/stage-c37-format.yml crates/trishul-snmp-py/src/lib.rs) <(git diff --name-only "$BASE" "$CAND" | LC_ALL=C sort)
out="$RUNNER_TEMP/c37-format-evidence"
root="$RUNNER_TEMP/c37-format-work"
tools="$GITHUB_WORKSPACE/.github/bench/c37-format"
mkdir -p "$out" "$root"
export PYTHONHASHSEED=0 CARGO_INCREMENTAL=0
unset RUSTFLAGS
python3 -m venv "$root/venv"
python="$root/venv/bin/python"
"$python" -m pip install --disable-pip-version-check --no-deps pytest==8.4.2 pluggy==1.6.0 iniconfig==2.1.0 packaging==25.0 pygments==2.19.2
export PYO3_PYTHON="$python" CARGO_TARGET_DIR="$root/target"
cpu=$("$python" -c 'import os; print(min(os.sched_getaffinity(0)))')
{
  printf 'baseline=%s\ncandidate=%s\ncpu=%s\nPYTHONHASHSEED=%s\n' "$BASE" "$CAND" "$cpu" "$PYTHONHASHSEED"
  rustc -Vv; cargo -V; "$python" -VV; "$python" -m pip freeze
  uname -a; lscpu; taskset -pc $$; cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max || true
} > "$out/environment.txt"
for arm in base candidate; do
  if [[ "$arm" == base ]]; then sha="$BASE"; else sha="$CAND"; fi
  work="$root/$arm"
  git worktree add --quiet --detach "$work" "$sha"
  (
    cd "$work"
    sha256sum Cargo.lock crates/trishul-snmp-py/{Cargo.lock,Cargo.toml} crates/trishul-snmp-py/src/lib.rs \
      crates/trishul-snmp-py/tests/test_decode_formatting.py .github/bench/c37-format/*
  ) > "$out/sources-$arm.txt"
  (cd "$work" && cargo test --locked --lib decode_unsigned_fast_path_and_9_byte_edge_cases) | tee "$out/ber-$arm.txt"
  grep -q '1 passed; 0 failed' "$out/ber-$arm.txt"
  for mode in time alloc; do
    mod="$root/modules/$arm/$mode"; mkdir -p "$mod"
    if [[ "$mode" == alloc ]]; then
      "$python" "$tools/overlay.py" "$work/crates/trishul-snmp-py" "$tools/probe.rs"
    fi
    (cd "$work" && cargo build --locked --release --manifest-path crates/trishul-snmp-py/Cargo.toml)
    cp "$CARGO_TARGET_DIR/release/libtrishul_snmp_rust.so" "$mod/trishul_snmp_rust.so"
    sha256sum "$mod/trishul_snmp_rust.so" >> "$out/binaries.txt"
    PYTHONPATH="$mod" "$python" -c 'import ctypes,sys,trishul_snmp_rust as s; assert s.__file__==sys.argv[1]; assert hasattr(ctypes.CDLL(s.__file__),"c35_calibrate")== (sys.argv[2]=="alloc")' "$mod/trishul_snmp_rust.so" "$mode"
  done
  PYTHONPATH="$root/modules/$arm/time" "$python" -m pytest -q "$work/crates/trishul-snmp-py/tests" | tee "$out/functional-$arm.txt"
done
# Require four distinct cdylibs, preventing accidental cross-arm stale builds.
test "$(awk '{print $1}' "$out/binaries.txt" | sort -u | wc -l)" -eq 4
for pair in {1..6}; do
  if (( pair % 2 == 1 )); then arms=(base candidate); else arms=(candidate base); fi
  for panel in text mixed no-text; do
    for n in 1 25 100 1000; do
      for mode in time alloc; do
        for arm in "${arms[@]}"; do
          mod="$root/modules/$arm/$mode"
          row=$(PYTHONPATH="$mod:$root/$arm/crates/trishul-snmp-py/tests" taskset -c "$cpu" \
            "$python" "$tools/driver.py" "$mode" "$panel" "$n" "$mod/trishul_snmp_rust.so")
          printf '%s\n' "$row" | "$python" -c 'import json,sys; r=json.load(sys.stdin); r.update(pair=int(sys.argv[1]),arm=sys.argv[2]); print(json.dumps(r,separators=(",",":")))' "$pair" "$arm" >> "$out/raw.jsonl"
        done
      done
    done
  done
  echo "Completed pair $pair: $(wc -l < "$out/raw.jsonl") process records"
done
"$python" "$tools/summarize.py" "$out" | tee "$out/summary.txt"
