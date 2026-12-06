#!/usr/bin/env bash
# Booth demo (about 5 minutes): scan → graph → auto-fix → hardened reference → canary drill.
set -euo pipefail
cd "$(dirname "$0")/.."
WP=./bin/wormpath
[ -x "$WP" ] || go build -o "$WP" ./cmd/wormpath
WORK=$(mktemp -d)
cp -R lab/org "$WORK/org"
mkdir -p out
pause() { read -r -p $'\n[enter] ' _ || true; echo; }

echo "== 1. If any one dependency turns malicious, how far does it spread?"
$WP scan "$WORK/org"
pause
echo "== 2. Interactive graph: out/demo-before.html"
$WP scan "$WORK/org" --format html --out out/demo-before.html
pause
echo "== 3. Safe automatic fixes (persist-credentials, --ignore-scripts, permissions)"
$WP fix "$WORK/org" --write
$WP scan "$WORK/org" --no-color | sed -n 3,5p
echo "   ...--ignore-scripts alone is not enough (WP002): build tools still run dependency code."
pause
echo "== 4. Hardened reference: split build/publish, OIDC only in publish jobs, cooldowns"
$WP scan lab/org-fixed
$WP scan lab/org-fixed --format html --out out/demo-after.html
pause
echo "== 5. Prove it: canary drill (names only, no network)"
$WP drill init --out "$WORK/canary" >/dev/null
(cd "$WORK/canary/npm" && npm pack --silent >/dev/null)
mkdir -p "$WORK/victim" && cd "$WORK/victim" && echo '{"name":"victim","version":"1.0.0"}' > package.json
NPM_TOKEN=npm_demo_not_real ACTIONS_ID_TOKEN_REQUEST_URL=https://example.invalid WORMPATH_DRILL_OUT="$WORK/drill.jsonl" \
  npm install --no-audit --no-fund --silent "$WORK/canary/npm/wormpath-canary-0.1.0.tgz"
cd - >/dev/null
$WP drill report "$WORK/drill.jsonl"
echo "Workspace: $WORK"
