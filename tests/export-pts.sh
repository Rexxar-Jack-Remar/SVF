#!/usr/bin/env bash
set -eo pipefail

MAX_JOBS=3  # 同时导出的程序数，设为 1 即串行
EXPORT_TIMEOUT=12h  # 每个 .bc 的导出时限，可写 30m、12h 等
[[ $MAX_JOBS =~ ^[1-9][0-9]*$ ]] || { echo "MAX_JOBS 必须是正整数" >&2; exit 1; }

root=$(cd "$(dirname "$0")/.." && pwd)
input=${1:-"$root/work/bc-in"}
output=${2:-"$root/work/pta"}
mkdir -p "$output"

shopt -s failglob
printf '%s\0' "$input"/*.bc | xargs -0 -r -n 1 -P "$MAX_JOBS" bash -c '
    wpa=$1
    output=$2
    limit=$3
    bc=$4
    name=$(basename "$bc" .bc)
    echo "Exporting $name"
    timeout --verbose --kill-after=30s "$limit" "$wpa" -vfspta \
        -write-ander="$output/$name.ander.pts" -write-vfs="$output/$name.vfs.pts" \
        "$bc" > "$output/$name.log" 2>&1 || exit $?
' _ "$root/Release-build/bin/wpa" "$output" "$EXPORT_TIMEOUT"
