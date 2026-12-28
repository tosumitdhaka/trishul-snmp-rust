#!/usr/bin/env bash
set -euo pipefail
: "${KIT:?}" "${ROOT:?}"
python3 "$KIT/dependencies.py"
