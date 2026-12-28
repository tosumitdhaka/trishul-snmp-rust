#!/usr/bin/env bash
set -euo pipefail
export ROOT="$RUNNER_TEMP/release-pair" KIT="$GITHUB_WORKSPACE/.github/bench/release-pair"
mkdir -p "$ROOT/evidence" "$ROOT/scratch"
export A_SHA=d2575091c4f7c177a517e21a93382eb16eb275a8 B_SHA=f9951914d39587fa48edd74e23dd62051d93325b
[[ "$(git rev-parse v0.2.4^{commit})" == "$A_SHA" ]]
git merge-base --is-ancestor "$B_SHA" "$GITHUB_SHA"
# Never feed arbitrary PR code or a modern fixture panic into the comparison.
[[ "$GITHUB_REPOSITORY" == tosumitdhaka/trishul-snmp-rust && "$GITHUB_REF_NAME" == perf/measured-usm-allocation-36 ]]
sha256sum "$KIT"/* > "$ROOT/evidence/harness-sha256.txt"
{
  uname -a; rustc -vV; cargo -V; python3 -VV; lscpu; df -h "$RUNNER_TEMP"
  cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max || true
  grep Cpus_allowed_list /proc/self/status
  printf '%s\n' "A=$A_SHA" "B=$B_SHA" "harness=$GITHUB_SHA"
} | tee "$ROOT/evidence/environment.txt"
export CARGO_TERM_COLOR=never TOKIO_WORKER_THREADS=2 PYTHONHASHSEED=0
for ARM in A B; do
  export ARM
  if [[ "$ARM" == A ]]; then export SHA="$A_SHA" VERSION=0.2.4; else export SHA="$B_SHA" VERSION=0.2.5; fi
  export ARM_ROOT="$ROOT/$ARM-src" OUT="$ROOT/$ARM"
  git worktree add --detach "$ARM_ROOT" "$SHA"
  test "$(git -C "$ARM_ROOT" rev-parse HEAD)" = "$SHA"
  test -z "$(git -C "$ARM_ROOT" status --porcelain)"
  mkdir -p "$OUT"
  (cd "$ARM_ROOT"; sha256sum Cargo.toml Cargo.lock crates/trishul-snmp-py/Cargo.toml crates/trishul-snmp-py/Cargo.lock crates/trishul-snmp-py/pyproject.toml) > "$ROOT/evidence/$ARM-records.sha256"
  (cd "$ARM_ROOT"; cargo tree --workspace --all-features --locked -e normal --target "$(rustc -vV | sed -n 's/^host: //p')" > "$ROOT/evidence/$ARM-normal.txt")
  (cd "$ARM_ROOT"; cargo tree --manifest-path crates/trishul-snmp-py/Cargo.toml --locked -e normal --target "$(rustc -vV | sed -n 's/^host: //p')" > "$ROOT/evidence/$ARM-py-normal.txt")
  bash "$KIT/build_native.sh"
  bash "$KIT/build_python.sh"
  (cd "$ARM_ROOT"; sha256sum -c "$ROOT/evidence/$ARM-records.sha256")
  cp -r "$OUT/py-logs" "$ROOT/evidence/$ARM-wheel-logs"
  cp "$OUT/native-input.sha256" "$ROOT/evidence/$ARM-native-inputs.sha256"
  cp "$OUT/native-artifact.sha256" "$ROOT/evidence/$ARM-native-artifacts.sha256"
  cp "$OUT/native-time.identity" "$ROOT/evidence/$ARM-native-time.identity"
  cp "$OUT/native-count.identity" "$ROOT/evidence/$ARM-native-count.identity"
done
unset ARM ARM_ROOT OUT SHA VERSION
"$ROOT/A/native-time" --fixture-digest > "$ROOT/evidence/A-fixture.sha256"
"$ROOT/B/native-time" --fixture-digest > "$ROOT/evidence/B-fixture.sha256"
cmp "$ROOT/evidence/A-fixture.sha256" "$ROOT/evidence/B-fixture.sha256"
cat "$ROOT/evidence/A-fixture.sha256"
test "$(sha256sum "$ROOT/A/native-time" | cut -d' ' -f1)" != "$(sha256sum "$ROOT/B/native-time" | cut -d' ' -f1)"
test "$(sha256sum "$ROOT/A/native-count" | cut -d' ' -f1)" != "$(sha256sum "$ROOT/B/native-count" | cut -d' ' -f1)"
(cd "$ROOT/scratch"; for arm in A B; do "$ROOT/$arm/py-time/bin/python" -I "$KIT/python_probe.py" contract 0 | tee "$ROOT/evidence/$arm-contract.json"; done)
bash "$KIT/sensitivity.sh"
test -s "$ROOT/dependencies.json"
cp "$ROOT/dependencies.json" "$ROOT/evidence/"
# Pin measurement processes and all of their threads identically; keep two cores if available.
CPUS="$(python3 -c 'import os;print(",".join(map(str, sorted(os.sched_getaffinity(0))[:2])))')"
BENCH_SERVER_CPU="$(python3 -c 'import os; a=sorted(os.sched_getaffinity(0));print(a[-1] if len(a)>2 else a[-1])')"; export BENCH_SERVER_CPU
printf 'measurement CPUs: %s, local Python responder CPU: %s\n' "$CPUS" "$BENCH_SERVER_CPU"  | tee -a "$ROOT/evidence/environment.txt"
(cd "$ROOT/scratch"; taskset -c "$CPUS" python3 "$KIT/paired.py")
