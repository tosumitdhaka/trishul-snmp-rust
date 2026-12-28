#!/usr/bin/env bash
# Local/CI artifact check. No publication or registry credentials.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/trishul-wheel.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/dist" "$tmp/deps" "$tmp/work"
python -m venv "$tmp/build"
build="$tmp/build/bin/python"
"$build" -m pip install 'maturin>=1.7,<2'
"$build" -m pip download --only-binary=:all: --dest "$tmp/deps" pytest
"$tmp/build/bin/maturin" build --release --locked \
    --manifest-path crates/trishul-snmp-py/Cargo.toml --out "$tmp/dist" --interpreter "$build"
wheels=("$tmp/dist"/*.whl)
test "${#wheels[@]}" -eq 1 && test -f "${wheels[0]}"
python -m venv "$tmp/install"
p="$tmp/install/bin/python"
"$p" -I -m pip install --no-index --no-deps "${wheels[0]}"
"$p" -I -m pip install --no-index --find-links "$tmp/deps" pytest
# Use stdlib TOML on the CI build interpreter (Python 3.11+).
expected=$("$build" -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
cp -R crates/trishul-snmp-py/tests "$tmp/work/tests"
(
    cd "$tmp/work"
    "$p" -I "$root/.github/scripts/check-installed-wheel.py" "${wheels[0]}" "$expected"
    "$p" -I -m pytest -v tests
)
TRISHUL_TEST_WHEEL_PYTHON="$p" cargo test --locked -p trishul-snmp --all-features \
    --test v3_manager python_wheel_v3_get_many_packet_count -- --exact --ignored --show-output \
    | tee "$tmp/v3-result"
grep -Fq 'installed wheel: authenticated V3 batch verified; four datagrams, no fallback' "$tmp/v3-result"
grep -Fq 'test result: ok. 1 passed; 0 failed' "$tmp/v3-result"
for package in trishul-snmp tsnmp; do
    actual=$(cargo run --quiet --locked -p "$package" --bin tsnmp -- version)
    test "$actual" = "$expected"
    cargo run --quiet --locked -p "$package" --bin tsnmp -- --help > "$tmp/cli-help"
    test -s "$tmp/cli-help"
    printf '%s CLI: tsnmp version = %s\n' "$package" "$actual"
done
