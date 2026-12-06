#!/bin/sh
# Guard demo: baseline -> npm install of the lab package through the guard -> check.
# Linux only. Needs root or passwordless sudo for the eBPF part (GitHub-hosted runners have it).
# GUARD_FLAGS=--no-sandbox shows detection only; the default sandbox refuses the privileged steps.
set -eu
cd "$(dirname "$0")/../.."
WP=$(cd "$(dirname "${WP:-./bin/wormpath}")" && pwd)/$(basename "${WP:-./bin/wormpath}")
BPFLOAD=$(cd "$(dirname "${BPFLOAD:-./bin/bpfload}")" && pwd)/$(basename "${BPFLOAD:-./bin/bpfload}")
SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo -n --preserve-env=RUNNER_TRACKING_ID,GITHUB_WORKSPACE,GITHUB_ACTIONS"
WORK=$(mktemp -d)
cp -r lab/guard/evil-pkg "$WORK/evil-pkg"
(cd "$WORK" && echo '{"name":"victim-app","version":"1.0.0","private":true}' > package.json)

echo "== 1. baseline (start of job)"
$SUDO "$WP" guard snapshot --out "$WORK/baseline.json"

echo "== 2. npm install through the guard (a fake NPM_TOKEN is present in the env)"
(cd "$WORK" && NPM_TOKEN=npm_fake_for_lab WORMPATH_LAB_BPFLOAD="$BPFLOAD" \
  "$WP" guard npm ${GUARD_FLAGS:-} --log "$WORK/guard.jsonl" -- install ./evil-pkg --foreground-scripts --no-audit --no-fund) || true

echo "== 3. what ps shows"
ps -eo pid,comm | grep -E 'bpfload|sleep' || echo "(no bpfload process visible)"

echo "== 4. check (end of job)"
set +e
$SUDO "$WP" guard check --baseline "$WORK/baseline.json" --scripts "$WORK/guard.jsonl" --out "$WORK/report.json"
code=$?
cp "$WORK/report.json" ./guard-report.json 2>/dev/null || true
exit $code
