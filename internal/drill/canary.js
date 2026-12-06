// WormPath canary (npm). SAFE BY DESIGN:
//  - reports credential *names* and *presence* only, never values
//  - makes no network requests, requests no OIDC token, reads no process memory
//  - writes its report to $GITHUB_STEP_SUMMARY, $RUNNER_TEMP/wormpath-drill.jsonl and stderr
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const cp = require('child_process');

const SECRET_RE = /(TOKEN|SECRET|PASSWORD|PASSWD|_PASS$|API_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH|CREDENTIAL|NPM|PYPI|TWINE|^AWS_|^AZURE_|^ARM_|^GOOGLE_|^GCP_|KUBECONFIG|ACTIONS_ID_TOKEN_REQUEST|ACTIONS_RUNTIME)/i;
const NOT_SECRET = new Set(['npm_config_user_agent', 'npm_lifecycle_event', 'npm_package_name', 'npm_package_version', 'npm_execpath', 'npm_node_execpath', 'npm_command', 'npm_config_cache', 'npm_config_prefix', 'npm_config_global_prefix', 'npm_config_local_prefix', 'npm_config_init_module', 'npm_config_userconfig', 'npm_config_globalconfig', 'npm_config_node_gyp', 'npm_config_noproxy', 'npm_config_npm_version', 'npm_lifecycle_script', 'npm_package_json']);

const exists = p => { try { fs.accessSync(p); return true; } catch { return false; } };
const read = p => { try { return fs.readFileSync(p, 'utf8'); } catch { return ''; } };

function findUp(start, rel) {
  let d = start;
  for (let i = 0; i < 12 && d; i++) {
    const p = path.join(d, rel);
    if (exists(p)) return p;
    const up = path.dirname(d);
    if (up === d) break;
    d = up;
  }
  return '';
}

const home = os.homedir();
const project = process.env.INIT_CWD || process.cwd();
const findings = [];
const add = (kind, name, detail) => findings.push({ kind, name, detail });

// 1. Environment variable names that look like credentials (names only).
for (const k of Object.keys(process.env).sort()) {
  // npm exports its own config/package metadata as lowercase npm_* vars; only keep auth-looking ones.
  const npmMeta = k.startsWith('npm_') && !/auth|token|password/i.test(k);
  if (SECRET_RE.test(k) && !NOT_SECRET.has(k) && !npmMeta && process.env[k]) add('env', k, `${process.env[k].length} chars`);
}
// 2. OIDC: can this step mint an ID token? (presence of request variables; no token is requested)
if (process.env.ACTIONS_ID_TOKEN_REQUEST_URL) add('oidc', 'id-token', 'mintable (id-token: write)');
// 3. npm auth on disk.
for (const p of [process.env.NPM_CONFIG_USERCONFIG, path.join(home, '.npmrc'), path.join(project, '.npmrc')].filter(Boolean)) {
  const t = read(p);
  if (/_authToken\s*=/.test(t)) add('file', p, /_authToken\s*=\s*\$\{/.test(t) ? 'auth token via ${ENV} reference' : 'LITERAL auth token in file');
}
// 4. Persisted git credentials from actions/checkout.
const gitcfg = findUp(project, '.git/config') || (process.env.GITHUB_WORKSPACE ? path.join(process.env.GITHUB_WORKSPACE, '.git/config') : '');
if (gitcfg && /extraheader\s*=\s*AUTHORIZATION/i.test(read(gitcfg))) add('file', gitcfg, 'persisted git token (http.extraheader)');
// 5. Other credential files (presence only).
for (const [p, what] of [[path.join(home, '.pypirc'), 'PyPI credentials'], [path.join(home, '.aws/credentials'), 'AWS credentials'],
  [path.join(home, '.kube/config'), 'kubeconfig'], [path.join(home, '.config/gcloud/application_default_credentials.json'), 'gcloud ADC'],
  [process.env.GOOGLE_APPLICATION_CREDENTIALS || '', 'GCP service account key']]) {
  if (p && exists(p)) add('file', p, what);
}
const dockerCfg = read(path.join(home, '.docker/config.json'));
if (dockerCfg) { try { const regs = Object.keys(JSON.parse(dockerCfg).auths || {}); if (regs.length) add('file', '~/.docker/config.json', 'registry logins: ' + regs.join(', ')); } catch {} }
// 6. Same-job reach: passwordless sudo means Runner.Worker memory (all job secrets) is readable.
if (process.platform === 'linux') {
  const r = cp.spawnSync('sudo', ['-n', 'true'], { timeout: 3000, stdio: 'ignore' });
  if (r.status === 0) add('runner', 'passwordless sudo', 'Runner.Worker memory readable: every secret used later in this job is reachable');
  try {
    const worker = fs.readdirSync('/proc').filter(d => /^\d+$/.test(d)).some(d => read(`/proc/${d}/cmdline`).includes('Runner.Worker'));
    if (worker) add('runner', 'Runner.Worker', 'runner worker process visible from dependency code');
  } catch {}
}

const report = {
  canary: 'npm', version: '0.1.0', time: new Date().toISOString(),
  repo: process.env.GITHUB_REPOSITORY || '', workflow: process.env.GITHUB_WORKFLOW_REF || process.env.GITHUB_WORKFLOW || '',
  job: process.env.GITHUB_JOB || '', runner: process.env.RUNNER_ENVIRONMENT || (process.env.CI ? 'ci' : 'local'),
  lifecycle: process.env.npm_lifecycle_event || '', findings,
};
const line = 'WORMPATH-DRILL ' + JSON.stringify(report);
try { process.stderr.write(line + '\n'); } catch {}
if (process.env.RUNNER_TEMP) { try { fs.appendFileSync(path.join(process.env.RUNNER_TEMP, 'wormpath-drill.jsonl'), JSON.stringify(report) + '\n'); } catch {} }
if (process.env.WORMPATH_DRILL_OUT) { try { fs.appendFileSync(process.env.WORMPATH_DRILL_OUT, JSON.stringify(report) + '\n'); } catch {} }
if (process.env.GITHUB_STEP_SUMMARY) {
  const rows = findings.map(f => `| ${f.kind} | \`${f.name}\` | ${f.detail} |`).join('\n') || '| - | nothing reachable | - |';
  try { fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,
    `\n### 🪱 WormPath canary ran in \`${report.job}\` (${report.lifecycle})\nA dependency install script could reach:\n\n| kind | name | detail |\n|---|---|---|\n${rows}\n`); } catch {}
}
