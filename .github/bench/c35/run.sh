#!/usr/bin/env bash
# Temporary, single-runner #35 evidence, removed before ordinary final CI.
set -euo pipefail
test "$(git rev-parse HEAD)" = "$CAND"
git merge-base --is-ancestor "$BASE" "$CAND"
test "$(git rev-parse "$CAND^")" = "$BASE"
diff -u <(printf '%s\n' .github/workflows/stage-c35.yml crates/trishul-snmp-py/src/lib.rs) <(git diff --name-only "$BASE" "$CAND" | LC_ALL=C sort)
out="$RUNNER_TEMP/c35-evidence"
mkdir -p "$out" "$RUNNER_TEMP/c35-work"
root="$RUNNER_TEMP/c35-work"
tools="$GITHUB_WORKSPACE/.github/bench/c35"
export TOKIO_WORKER_THREADS=2 PYTHONHASHSEED=0 CARGO_INCREMENTAL=0
unset RUSTFLAGS
python3 -m venv "$root/venv"
python="$root/venv/bin/python"
"$python" -m pip install --disable-pip-version-check --no-deps pytest==8.4.2 pluggy==1.6.0 iniconfig==2.1.0 packaging==25.0 pygments==2.19.2
export PYO3_PYTHON="$python"
export CARGO_TARGET_DIR="$root/target"
{
  printf 'baseline=%s\ncandidate=%s\n' "$BASE" "$CAND"
  rustc -Vv; cargo -V; "$python" -VV; "$python" -m pip freeze
  uname -a; lscpu; taskset -pc $$; cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max || true
  printf 'TOKIO_WORKER_THREADS=%s PYTHONHASHSEED=%s\n' "$TOKIO_WORKER_THREADS" "$PYTHONHASHSEED"
} > "$out/environment.txt"
for arm in base candidate; do
  if [[ "$arm" == base ]]; then sha="$BASE"; else sha="$CAND"; fi
  work="$root/$arm"
  git worktree add --quiet --detach "$work" "$sha"
  {
    echo "$arm $sha"
    (cd "$work" && sha256sum Cargo.lock crates/trishul-snmp-py/{Cargo.lock,Cargo.toml} crates/trishul-snmp-py/src/lib.rs)
  } >> "$out/source.txt"
  for mode in time alloc; do
    mod="$root/modules/$arm/$mode"; mkdir -p "$mod"
    if [[ "$mode" == alloc ]]; then
      "$python" "$tools/overlay.py" "$work/crates/trishul-snmp-py" "$tools/probe.rs"
    fi
    # Distinct paths for each normal/overlay crate root; enforce a rebuild of the binding.
    # The normal and instrumented artifacts are copied aside; dependencies share the target cache.
    (cd "$work" && cargo build --locked --release --manifest-path crates/trishul-snmp-py/Cargo.toml)
    cp "$CARGO_TARGET_DIR/release/libtrishul_snmp_rust.so" "$mod/trishul_snmp_rust.so"
    sha256sum "$mod/trishul_snmp_rust.so" >> "$out/binaries.txt"
    PYTHONPATH="$mod" "$python" -c 'import sys,trishul_snmp_rust as s; assert s.__file__ == sys.argv[1]; assert hasattr(s.SharedPoller, "_c35_state") == (sys.argv[2]=="alloc")' "$mod/trishul_snmp_rust.so" "$mode"
  done
  PYTHONPATH="$root/modules/$arm/time" "$python" -m pytest -q "$work/crates/trishul-snmp-py/tests/test_bindings.py" -k shared_poller_cache_identity_order_and_recovery | tee "$out/functional-$arm.txt"
  PYTHONPATH="$root/modules/$arm/alloc" "$python" "$tools/cap_test.py" "$work" | tee "$out/cap-$arm.json"
done
# Binding variants must not accidentally point to the same cdylib.
test "$(awk '{print $1}' "$out/binaries.txt"|sort -u|wc -l)" -eq 4
readarray -t cpus < <("$python" -c 'import os; print(*sorted(os.sched_getaffinity(0)), sep="\n")')
test "${#cpus[@]}" -ge 2
if (( ${#cpus[@]} >= 4 )); then
  client="${cpus[0]},${cpus[1]}"; server="${cpus[2]},${cpus[3]}"
else
  client="${cpus[0]}"; server="${cpus[1]}"
fi
printf 'client_cpus=%s server_cpus=%s\n' "$client" "$server" >> "$out/environment.txt"
ports="$root/ports.json"
PYTHONPATH="$root/modules/base/time" taskset -c "$server" "$python" "$tools/driver.py" server --ports "$ports" > "$out/responder.log" 2>&1 &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
for _ in {1..100}; do
  if [[ -s "$ports" ]]; then break; fi
  kill -0 "$pid"
  sleep 0.1
done
test -s "$ports"
for pair in {1..6}; do
  if (( pair % 2 == 1 )); then arms=(base candidate); else arms=(candidate base); fi
  for case in warm-single warm-batch cold-batch dup-warm dup-cold; do
    if [[ "$case" == dup-* ]]; then sizes=(16 32); else sizes=(1 16 64 256); fi
    for n in "${sizes[@]}"; do
      for mode in time alloc; do
        for arm in "${arms[@]}"; do
          kill -0 "$pid"
          result=0
          row=$(PYTHONPATH="$root/modules/$arm/$mode" taskset -c "$client" "$python" "$tools/driver.py" client --ports "$ports" --case "$case" --size "$n" --mode "$mode") || result=$?
          "$python" -c 'import json,sys; x=json.loads(sys.argv[1]); x.update(pair=int(sys.argv[2]),arm=sys.argv[3],case=sys.argv[4],size=int(sys.argv[5]),mode=sys.argv[6]); print(json.dumps(x,separators=(",",":")))' "$row" "$pair" "$arm" "$case" "$n" "$mode" >> "$out/raw.jsonl"
          if (( result != 0 )); then echo "$row" >&2; exit "$result"; fi
        done
      done
    done
  done
  echo "Completed pair $pair; $(wc -l < "$out/raw.jsonl") process observations."
done
kill -TERM "$pid"
server_exit=0; wait "$pid" || server_exit=$?
[[ "$server_exit" -eq 143 || "$server_exit" -eq 0 ]]
trap - EXIT
"$python" "$tools/summarize.py" "$out" | tee "$out/summary.txt"
