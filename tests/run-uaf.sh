#!/usr/bin/env bash
set -e

root=$(cd "$(dirname "$0")/.." && pwd)
exec python3 "$root/tests/alias-clients/end_to_end.py" "${BC_DIR:-$root/work/bc-in}" \
    --pta-dir "${PTA_DIR:-$root/work/pta}" --pta both --clients uaf \
    --timeout-s 43200 --memory-limit-gb 96 --run-name "uaf-$(date +%Y%m%d-%H%M%S)" "$@"
