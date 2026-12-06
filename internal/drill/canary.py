# WormPath canary (PyPI). SAFE BY DESIGN:
#  - reports credential *names* and *presence* only, never values
#  - makes no network requests, requests no OIDC token, reads no process memory
#  - runs from setup.py, i.e. whenever pip/uv/build builds this sdist
import datetime
import json
import os
import re
import subprocess
import sys

SECRET_RE = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|_PASS$|API_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH|CREDENTIAL|NPM|PYPI|TWINE|^AWS_|^AZURE_|^ARM_|^GOOGLE_|^GCP_|KUBECONFIG|ACTIONS_ID_TOKEN_REQUEST|ACTIONS_RUNTIME)", re.I)


def _read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _find_up(start, rel):
    d = os.path.abspath(start)
    for _ in range(12):
        p = os.path.join(d, rel)
        if os.path.exists(p):
            return p
        up = os.path.dirname(d)
        if up == d:
            break
        d = up
    return ""


def run():
    home = os.path.expanduser("~")
    findings = []

    def add(kind, name, detail):
        findings.append({"kind": kind, "name": name, "detail": detail})

    for k in sorted(os.environ):
        if SECRET_RE.search(k) and os.environ[k]:
            add("env", k, "%d chars" % len(os.environ[k]))
    if os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"):
        add("oidc", "id-token", "mintable (id-token: write)")
    for p in [os.path.join(home, ".npmrc"), os.path.join(os.getcwd(), ".npmrc")]:
        t = _read(p)
        if re.search(r"_authToken\s*=", t):
            add("file", p, "auth token via ${ENV} reference" if re.search(r"_authToken\s*=\s*\$\{", t) else "LITERAL auth token in file")
    ws = os.environ.get("GITHUB_WORKSPACE", "")
    gitcfg = _find_up(os.getcwd(), ".git/config") or (os.path.join(ws, ".git/config") if ws else "")
    if gitcfg and re.search(r"extraheader\s*=\s*AUTHORIZATION", _read(gitcfg), re.I):
        add("file", gitcfg, "persisted git token (http.extraheader)")
    for p, what in [(os.path.join(home, ".pypirc"), "PyPI credentials"), (os.path.join(home, ".aws/credentials"), "AWS credentials"),
                    (os.path.join(home, ".kube/config"), "kubeconfig"), (os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", ""), "GCP service account key")]:
        if p and os.path.exists(p):
            add("file", p, what)
    if sys.platform.startswith("linux"):
        try:
            if subprocess.run(["sudo", "-n", "true"], timeout=3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                add("runner", "passwordless sudo", "Runner.Worker memory readable: every secret used later in this job is reachable")
        except Exception:
            pass
        try:
            if any("Runner.Worker" in _read("/proc/%s/cmdline" % d) for d in os.listdir("/proc") if d.isdigit()):
                add("runner", "Runner.Worker", "runner worker process visible from dependency code")
        except OSError:
            pass

    report = {
        "canary": "pypi", "version": "0.1.0", "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repo": os.environ.get("GITHUB_REPOSITORY", ""), "workflow": os.environ.get("GITHUB_WORKFLOW_REF", os.environ.get("GITHUB_WORKFLOW", "")),
        "job": os.environ.get("GITHUB_JOB", ""), "runner": os.environ.get("RUNNER_ENVIRONMENT", "ci" if os.environ.get("CI") else "local"),
        "lifecycle": "setup.py " + " ".join(sys.argv[1:2]), "findings": findings,
    }
    line = "WORMPATH-DRILL " + json.dumps(report)
    sys.stderr.write(line + "\n")
    for target in [os.path.join(os.environ["RUNNER_TEMP"], "wormpath-drill.jsonl") if os.environ.get("RUNNER_TEMP") else "", os.environ.get("WORMPATH_DRILL_OUT", "")]:
        if target:
            try:
                with open(target, "a") as f:
                    f.write(json.dumps(report) + "\n")
            except OSError:
                pass
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        rows = "\n".join("| %s | `%s` | %s |" % (f["kind"], f["name"], f["detail"]) for f in findings) or "| - | nothing reachable | - |"
        try:
            with open(summary, "a") as f:
                f.write("\n### 🪱 WormPath canary ran in `%s` (%s)\nA dependency build script could reach:\n\n| kind | name | detail |\n|---|---|---|\n%s\n" % (report["job"], report["lifecycle"], rows))
        except OSError:
            pass
