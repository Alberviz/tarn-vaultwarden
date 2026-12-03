#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../src/icons"
command -v resvg >/dev/null || { echo "resvg is required: https://github.com/linebender/resvg" >&2; exit 1; }
for size in 16 32; do resvg -w "$size" -h "$size" mark-small.svg "icon-$size.png"; done
for size in 48 128; do resvg -w "$size" -h "$size" mark.svg "icon-$size.png"; done
resvg -w 512 -h 512 mark.svg ../../docs/media/icon-512.png
