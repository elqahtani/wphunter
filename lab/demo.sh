#!/usr/bin/env bash
# wphunter judol-hunting demo (offline lab, ~60 seconds, no Docker).
#   1. Legacy User-Agent diff says CLEAN on an IP-verified + referrer kit
#   2. Multi-perspective scan proves the infection (with index evidence)
#   3. locate finds the planted sources inside the WordPress tree
#   4. campaign links two sites infected with the same renamed kit
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-python3}
PORT=${PORT:-8899}
OUT=$(mktemp -d)
trap 'kill $SRV 2>/dev/null || true; wait $SRV 2>/dev/null || true; rm -rf "$OUT"' EXIT

$PY lab/cloak_server.py --port "$PORT" --mode ipverify,referrer >/dev/null 2>&1 &
SRV=$!
sleep 1
BASE="http://127.0.0.1:$PORT"
sed "s#http://127.0.0.1:8899#$BASE#" lab/serp-evidence.txt > "$OUT/serp.txt"

step() { printf '\n\033[1;36m━━ %s ━━\033[0m\n' "$*"; }

step "1/4  Legacy check: fetch as Googlebot, diff against browser"
$PY scanner.py --url "$BASE" --detect-judol --legacy-cloaking --max-pages 0 --no-banner --yes 2>&1 \
  | grep -E "Layer 2|Cloaking|Verdict:" || true

step "2/4  wphunter: 7 perspectives + index evidence"
$PY scanner.py --url "$BASE" --detect-judol --serp-file "$OUT/serp.txt" --max-pages 0 --no-banner --yes \
  -f json -o "$OUT/outside.json" 2>&1 | grep -E "Perspectives|\[!\] (conditional|hidden|fake|ip_)|Verdict:" || true

step "3/4  locate: where does it come from?"
$PY scanner.py locate lab/wp-infected --sql lab/wp-infected/dump.sql \
  --from-report "$OUT/outside.json" --site "127.0.0.1:$PORT" -o "$OUT/inside-1.json" || true

step "4/4  campaign: a second site with a renamed copy of the kit"
$PY scanner.py locate lab/wp-infected-2 --site fisip.contoh2.go.id -f json -o "$OUT/inside-2.json" >/dev/null 2>&1 || true
$PY scanner.py campaign "$OUT/outside.json" "$OUT/inside-1.json" "$OUT/inside-2.json"
