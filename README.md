# WormPath

**If any one of your dependencies turns malicious tomorrow, how far does it spread?**

Self-propagating supply-chain worms such as Shai-Hulud (Sep 2025), Shai-Hulud 2.0 (Nov 2025) and
Mini Shai-Hulud (May 2026) all follow the same loop:

```
malicious version installed → install script runs in CI or on a laptop
  → steals a publish credential (npm/PyPI token, OIDC, GITHUB_TOKEN, PAT)
  → publishes a trojanized version of *your* package → your consumers install it → repeat
```

Existing tools are reactive: SCA flags a package after an advisory exists, and Shai-Hulud
scanners match known IOCs after you are already infected. Workflow linters look at one YAML file
at a time. WormPath answers the question **before** the next wave: it maps every path a worm could
take through your organisation's pipelines and registries, proves the paths with a safe canary,
fixes what can be fixed automatically, and guards install scripts and CI runners at runtime.

```
[2 hops]
☣ Any compromised third-party dependency
└─ runs-dependency-code (npm ci)
  ⚙ ui-lib/release.yml:publish
  └─ steals-publish-credential (direct: NPM_TOKEN, OIDC token)
    📦 npm:@lab/ui-lib
    └─ installed-by (declared dependency of sdk-py)
      ⚙ sdk-py/release.yml:build-and-publish
      └─ steals-publish-credential (direct: OIDC token)
        📦 pypi:lab-sdk
        └─ installed-by (declared dependency of web-app)
          ⚙ web-app/deploy.yml:deploy
          └─ reads-secret (same-job via exported to env/disk)
            🔑 aws credentials (aws-actions/configure-aws-credentials) [cloud]
```

## How it is different

| | SAST | DAST | SCA | Workflow linters | **WormPath** |
|---|---|---|---|---|---|
| Looks at | your code | running app | dependency list + CVE DB | one workflow file | org-wide graph: install → credential → publish → consumer |
| Needs a known-bad package | no | no | **yes** | no | **no** (assumes any dependency can turn) |
| Crosses repos and registries | no | no | no | no | **yes** (npm → PyPI → cloud) |
| Proves exploitability | no | yes (app) | no | no | **yes**, safe canary drill |

[![ci](https://github.com/elqahtani/wormpath/actions/workflows/ci.yml/badge.svg)](https://github.com/elqahtani/wormpath/actions/workflows/ci.yml)

## Install

```sh
go install github.com/elqahtani/wormpath/cmd/wormpath@latest   # or: make build
```

Prebuilt binaries for Linux, macOS and Windows are on the [releases page](https://github.com/elqahtani/wormpath/releases).

## Usage

```sh
wormpath scan ./my-repo                      # one repository
wormpath scan ./org-checkout                 # a directory of repositories (cross-repo hops)
wormpath scan ./org --format html --out report.html
wormpath scan ./org --format sarif --out wormpath.sarif --fail-on critical

wormpath collect github --org my-org --out corpus   # fetch only workflows + manifests via the API
wormpath scan corpus

wormpath fix ./my-repo            # dry run
wormpath fix ./my-repo --write    # apply safe edits

wormpath drill init --out canary  # generate safe canary packages (npm + PyPI)
wormpath drill report job.log     # summarise what the canary could reach
```

Try it on the bundled lab organisation:

```sh
make build && ./bin/wormpath scan lab/org
./bin/wormpath scan lab/org-fixed  # the same org, hardened: 0 credential-theft paths
./scripts/demo.sh                 # booth demo: scan → graph → fix → hardened → canary drill
```

## GitHub Action

```yaml
jobs:
  wormpath:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # upload SARIF to code scanning
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: elqahtani/wormpath@v0.2.0
        with:
          path: .            # repo dir, or a dir of repos
          fail-on: critical  # critical | high | medium | low | none
```

Findings show up under **Security → Code scanning**, and the text report is written to the job summary.
See [`examples/wormpath.yml`](examples/wormpath.yml).

## What it detects

| Rule | Check |
|---|---|
| WP001 | Install-time dependency code (lifecycle scripts, sdist builds) runs in a job that can publish |
| WP002 | Dependency code runs in a publishing job even though install hooks are disabled (`--ignore-scripts` is not enough) |
| WP003 | `actions/checkout` persists a token to `.git/config` before dependency code runs |
| WP004 | `id-token: write` (OIDC minting for trusted publishing / cloud) is exposed to dependency code |
| WP005 | Secrets reachable by dependency code (direct, or same-job via `/proc/<pid>/environ` / Runner.Worker memory) |
| WP006 | A build artifact from a dependency-executing job is published by another job (worm spreads through your package, no token needed) |
| WP007 | Cache-poisoning bridge from a default-branch job into a publishing job |
| WP008 | Self-hosted runner shared between dependency-executing and publishing jobs |
| WP009 | No release-age cooldown for Renovate/Dependabot updates |
| WP010 | GITHUB_TOKEN permissions undeclared in a job running dependency code |
| WP011 | Pwn request: an outsider-triggered workflow (`pull_request_target` / `workflow_run`) checks out the PR head and runs it in a job with secrets, OIDC or write permissions |
| WP012 | TOCTOU: a comment/label-gated privileged job checks out a pull-request head resolved at run time (gate output, `pull/<N>/head` fetch, or head ref) instead of the exact reviewed SHA |

WP001–WP010 are the **latent** class: they only bite once a dependency is compromised (the Shai-Hulud / IronWorm model). WP011–WP012 are the **outsider-triggerable** class: an external contributor needs only an open pull request — no dependency compromise and (WP011) no maintainer approval of their code. The latter is what bug-bounty programs such as Google OSS VRP actually pay for. WormPath cannot see authorization logic that lives in shell scripts or job `if:` conditions, so WP011/WP012 flag the dangerous shape and ask you to verify the gate.

Details that matter:

- **Reach levels.** `direct` means the credential is in the env or on disk of the step that runs
  dependency code. `same-job` means it only appears in another step of the same job. A malicious
  install script can still get it: a background process can read `/proc/<pid>/environ` of later
  steps (same uid), and GitHub-hosted runners have passwordless sudo, so Runner.Worker memory is
  readable. That is the technique used in the tj-actions/changed-files compromise (CVE-2025-30066).
- **Package-manager defaults.** pnpm ≥ 10 and bun do not run dependency lifecycle scripts by
  default. npm, yarn and pip/uv sdist builds do. Python wheels can still ship `.pth` files that
  execute when the interpreter starts.
- **`--ignore-scripts` is not the end.** Build tools and test runners load dependency code anyway,
  so publishing from the job that builds is still a propagation path.
- **Script resolution.** `npm run release` / `pnpm run ci-publish` / changesets `publish-script`
  are resolved through `package.json` scripts to find hidden publish steps.

## Canary drill (prove it, safely)

`wormpath drill init` generates an npm package (`preinstall`) and a PyPI sdist (`setup.py`) that
report **only the names and presence** of credentials reachable from dependency code: env var
names, OIDC availability, `.npmrc` auth, the persisted git token, cloud credential files, and
passwordless sudo. They never read secret values, never request an OIDC token, never read process
memory and make no network connections. Run drills only on repositories you own or are authorised
to test, and keep real publish steps out of drill branches.

## Guard (runtime): stop it while it happens

Scan **predicts** the paths, drill **proves** them, guard **watches and blocks** at runtime.

```bash
# every npm lifecycle script runs through the guard: per-package attribution, secrets scrubbed
wormpath guard npm -- ci

# on a CI runner: baseline at job start, check at job end (sudo to see BPF programs)
sudo -n --preserve-env=RUNNER_TRACKING_ID,GITHUB_WORKSPACE wormpath guard snapshot --out base.json
wormpath guard npm --log guard.jsonl -- ci
sudo -n --preserve-env=RUNNER_TRACKING_ID,GITHUB_WORKSPACE wormpath guard check --baseline base.json --scripts guard.jsonl
```

`guard npm` sets npm's `script-shell` to wormpath itself, so each `preinstall`/`install`/`postinstall`
runs through it with the package name and version known (no root, no kernel hook). Secrets such as
`NPM_TOKEN`, `GITHUB_TOKEN`, `AWS_*` and the OIDC request variables are removed from the script's
environment (`--no-scrub` to disable, `--allow-env` for exceptions), and every process the script
leaves behind is recorded (`--kill` to kill them).

On Linux each script also runs in a **sandbox** (on by default, `--no-sandbox` to disable): it is
started with `no_new_privs`, so `sudo`/setuid binaries cannot raise it to root, and a seccomp filter
refuses `bpf`, kernel-module loading, `mount`/`umount`, `ptrace`, `process_vm_readv` and
`perf_event_open` with `EPERM`. Through seccomp user notification the guard sees each refused call
and every `sudo`/`su`/`pkexec` exec, and reports them per package (WG010). Packages that genuinely
need root at install time can be exempted with `--allow-privileged name1,name2`.

| Rule | Detects |
|---|---|
| WG001 | **New eBPF program loaded during the job**, attributed to the install script that was running (IronWorm-style eBPF rootkits) |
| WG002 | **Hidden process**: alive per the kernel (`kill -0`) but missing from, or masked in, `/proc` |
| WG003 | Process that outlived its install script (daemonised implant) |
| WG004 | Job process with a missing/changed `RUNNER_TRACKING_ID`: escapes runner cleanup and persists on self-hosted runners |
| WG005 | Persistence: shell rc, `ld.so.preload`, cron, systemd, sudoers, `~/.npmrc`, `authorized_keys`, git hooks |
| WG006 | Files next to `Runner.Worker` / `Runner.Listener` modified |
| WG007 | Install script ran with secrets in its environment |
| WG008 | New long-running process after the job's steps |
| WG010 | **Install script tried a privileged operation** (sudo, eBPF, kernel module, mount, reading another process' memory) and the sandbox refused it |
| WG009 | Kernel lockdown off: root (passwordless sudo on CI) can load eBPF freely |

Try it: `lab/guard/run.sh` installs an **inert** lab package that loads a do-nothing eBPF program,
hides its holder process with a bind mount, leaves a `sleep` outside runner cleanup and touches
`~/.bashrc`. CI runs it on every push (`guard-lab` job) twice: with `--no-sandbox` it must detect
WG001–WG005, with the default sandbox the sudo step must be refused (WG010) so no eBPF program is
loaded and nothing is hidden. It also checks that installing
`esbuild`, `bcrypt` and `core-js` raises nothing. Linux for BPF/process checks; macOS gets
attribution, scrubbing and persistence checks only.

## Limitations (v0.1)

- GitHub Actions only (GitLab CI and Jenkins are on the roadmap), npm + PyPI ecosystems.
- Remote composite actions and reusable workflows from other repos are not expanded; installs
  hidden inside them are inferred from `npm/pnpm/yarn run` usage.
- Downstream consumers are found within the scanned set of repositories; public dependents
  (deps.dev) are on the roadmap.
- Static findings are hypotheses until a drill confirms them. Do not publish claims about third-party
  projects without verification and coordinated disclosure.

## License

MIT
