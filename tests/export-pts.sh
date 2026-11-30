#!/usr/bin/env bash
set -eo pipefail

MAX_JOBS=3  # 同时导出的程序数，设为 1 即串行
[[ $MAX_JOBS =~ ^[1-9][0-9]*$ ]] || { echo "MAX_JOBS 必须是正整数" >&2; exit 1; }

root=$(cd "$(dirname "$0")/.." && pwd)
input=${1:-"$root/work/bc-in"}
output=${2:-"$root/work/pta"}
mkdir -p "$output"

shopt -s failglob
printf '%s\0' "$input"/*.bc | xargs -0 -r -n 1 -P "$MAX_JOBS" bash -c '
    wpa=$1
    output=$2
    bc=$3
    name=$(basename "$bc" .bc)
    echo "Exporting $name"
    exec "$wpa" -vfspta \
        -write-ander="$output/$name.ander.pts" -write-vfs="$output/$name.vfs.pts" \
        "$bc" > "$output/$name.log" 2>&1
' _ "$root/Release-build/bin/wpa" "$output"
