#!/bin/sh
set -eu
cd "$(dirname "$0")"
version=$(python3 -I -c 'import json;print(json.load(open("manifest.json"))["version"])')
mkdir -p dist
out="dist/vaultwarden-for-tarn-$version.zip"
rm -f "$out"
zip -q -X "$out" manifest.json background.js content.js popup.html popup.js options.html options.js
echo "$out"
