# Black Hat Arsenal submission notes

## Title
WormPath: Mapping and Proving Supply-Chain Worm Propagation Paths Before the Next Shai-Hulud

## Abstract (draft)
Three waves of self-propagating npm/PyPI worms (Shai-Hulud, Shai-Hulud 2.0, Mini Shai-Hulud) showed
that one malicious install script can steal publish credentials and re-publish its victims' own
packages. Existing tooling detects known IOCs after the fact, and workflow linters reason about one
YAML file at a time. WormPath answers the question beforehand: if any dependency turns malicious, how
far can it spread through your organisation? It builds a propagation graph across repositories and
registries (install-time code execution → reachable credentials, including persisted checkout tokens,
OIDC and same-job secrets → publishable packages → downstream consumers), resolves package.json
scripts and changesets to find hidden publish steps, and separates credential theft from build-output
poisoning. A safe canary "worm drill" proves each path by reporting only credential names, and safe
auto-fixes plus a hardened reference show the graph collapsing. Live demo: a lab organisation with a
two-hop npm → PyPI → AWS path, auto-fix, and drill.

## Track
Vulnerability Assessment / Code Assessment (secondary: Exploitation and Ethical Hacking)

## Demo plan (5 min) — scripts/demo.sh
1. `wormpath scan lab/org`: 2-hop chain, readiness 0/100, 9 credential-theft paths
2. HTML graph, hover to trace
3. `wormpath fix --write`: safe edits; WP002 shows why --ignore-scripts is not enough
4. `wormpath scan lab/org-fixed`: 0 credential-theft paths, 88/100, residual WP006 explained
5. `wormpath drill`: canary proves what an install script can reach (names only)

## Before submitting
- Rename the Go module / repo to your GitHub account and tag v0.1.0.
- Scan a corpus of popular repos, manually verify, and responsibly disclose before quoting numbers.
- Record a backup demo video (required for on-demand / in case of booth network issues).
