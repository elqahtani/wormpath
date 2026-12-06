package analyze

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/elqahtani/wormpath/internal/ghactions"
	"github.com/elqahtani/wormpath/internal/manifest"
	"github.com/elqahtani/wormpath/internal/model"
)

func labRepos(t *testing.T) []*model.Repo {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "lab", "org")
	var repos []*model.Repo
	for _, n := range []string{"hardened-lib", "sdk-py", "ui-lib", "web-app"} {
		r, warns := manifest.LoadRepo(n, filepath.Join(root, n))
		if len(warns) > 0 {
			t.Fatalf("warnings loading %s: %v", n, warns)
		}
		repos = append(repos, r)
	}
	return repos
}

func TestLabMultiHopChain(t *testing.T) {
	repos := labRepos(t)
	jobs := Analyze(repos)
	g := BuildGraph(jobs)
	chains := g.Chains()
	if len(chains) == 0 || chains[0].Hops != 2 {
		t.Fatalf("expected a 2-hop chain first, got %+v", chains)
	}
	var labels []string
	for _, n := range chains[0].Nodes {
		labels = append(labels, n.Label)
	}
	got := strings.Join(labels, " > ")
	for _, want := range []string{"ui-lib/release.yml:publish", "@lab/ui-lib", "sdk-py/release.yml:build-and-publish", "lab-sdk", "web-app/deploy.yml:deploy"} {
		if !strings.Contains(got, want) {
			t.Errorf("chain %q missing %q", got, want)
		}
	}
}

func TestLabFindings(t *testing.T) {
	repos := labRepos(t)
	jobs := Analyze(repos)
	f := Findings(repos, jobs, BuildGraph(jobs))
	count := map[string]int{}
	for _, x := range f {
		count[x.RuleID+"/"+x.Severity+"/"+x.Repo]++
	}
	for _, want := range []string{"WP001/critical/ui-lib", "WP001/critical/sdk-py", "WP006/medium/hardened-lib", "WP004/high/web-app"} {
		if count[want] == 0 {
			t.Errorf("missing finding %s; got %v", want, count)
		}
	}
	for k := range count {
		if strings.HasPrefix(k, "WP001") && strings.HasSuffix(k, "hardened-lib") {
			t.Errorf("hardened-lib should have no WP001: %s", k)
		}
	}
}

func parseJob(t *testing.T, yml string, repo *model.Repo) *JobAnalysis {
	t.Helper()
	wf, err := ghactions.Parse("r", ".github/workflows/x.yml", []byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	if repo == nil {
		repo = &model.Repo{Name: "r"}
	}
	repo.Workflows = []*model.Workflow{wf}
	return Analyze([]*model.Repo{repo})[0]
}

func TestIgnoreScriptsAndReach(t *testing.T) {
	ja := parseJob(t, `
on: push
permissions: {contents: read}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {persist-credentials: false}
      - run: npm ci --ignore-scripts
      - run: npm publish
        env: {NODE_AUTH_TOKEN: "${{ secrets.NPM_TOKEN }}"}
`, nil)
	if ja.HasActiveExec() {
		t.Fatalf("npm ci --ignore-scripts with no later dependency run should be inactive: %+v", ja.Active)
	}
	if ja.PersistedAt != -1 {
		t.Errorf("persist-credentials false not honoured")
	}

	ja = parseJob(t, `
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    env: {NPM_TOKEN: "${{ secrets.NPM_TOKEN }}"}
    steps:
      - run: |
          npm ci
      - run: npm publish
`, nil)
	reach, names := ja.PublishReach()
	if reach != ReachDirect || len(names) != 1 || names[0] != "NPM_TOKEN" {
		t.Errorf("job-level NPM_TOKEN should be direct, got %s %v", reach, names)
	}

	ja = parseJob(t, `
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: yarn install --frozen-lockfile
      - run: yarn npm publish
        env: {YARN_NPM_AUTH_TOKEN: "${{ secrets.NPM_TOKEN }}"}
`, nil)
	reach, _ = ja.PublishReach()
	if reach != ReachSameJob {
		t.Errorf("step-scoped token should be same-job, got %q", reach)
	}
}

func TestPnpm10Mitigated(t *testing.T) {
	repo := &model.Repo{Name: "r", Manifests: []model.Manifest{{Path: "package.json", Ecosystem: model.NPM, PackageManager: "pnpm@10.4.0"}}}
	ja := parseJob(t, `
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: pnpm install
`, repo)
	if len(ja.Execs) != 1 || ja.Execs[0].Mitigated == "" {
		t.Fatalf("pnpm 10 install should be mitigated: %+v", ja.Execs)
	}
}

func TestCdTracksDirectory(t *testing.T) {
	ex := DetectExecs(&model.Step{Run: "cd web && npm ci\ncd ../api\npip install -r requirements.txt"}, "", &model.Repo{}, func(string) bool { return false })
	if len(ex) != 2 || ex[0].Dir != "web" || ex[1].Dir != "api" || ex[1].ReqFiles[0] != "api/requirements.txt" {
		t.Fatalf("unexpected execs: %+v", ex)
	}
}

func TestSecretRefs(t *testing.T) {
	got := SecretRefs(`${{ secrets.NPM_TOKEN }} and ${{ secrets['PYPI_TOKEN'] }}`)
	if len(got) != 2 || got[0] != "NPM_TOKEN" || got[1] != "PYPI_TOKEN" {
		t.Fatalf("got %v", got)
	}
	if CredKind("DOCS_BOT_PAT") != "github-pat" || CredKind("TWINE_PASSWORD") != "pypi-publish" || CredKind("AWS_ROLE") != "cloud" {
		t.Fatal("credential classification")
	}
}

func TestLabFixedHasNoCredentialPaths(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "lab", "org-fixed")
	var repos []*model.Repo
	for _, n := range []string{"hardened-lib", "sdk-py", "ui-lib", "web-app"} {
		r, warns := manifest.LoadRepo(n, filepath.Join(root, n))
		if len(warns) > 0 {
			t.Fatalf("warnings loading %s: %v", n, warns)
		}
		repos = append(repos, r)
	}
	jobs := Analyze(repos)
	g := BuildGraph(jobs)
	for _, e := range g.Edges {
		if e.Kind == EdgePublishCred || e.Kind == EdgeReadsSecret || e.Kind == EdgeTokenWrite {
			t.Errorf("unexpected credential edge %s -> %s (%s)", e.From, e.To, e.Detail)
		}
	}
	for _, f := range Findings(repos, jobs, g) {
		if f.RuleID != "WP006" {
			t.Errorf("unexpected finding %s %s %s", f.RuleID, f.Repo, f.Message)
		}
	}
}

func TestGuardWrappedNpmStillRunsDependencyCode(t *testing.T) {
	no := func(string) bool { return false }
	for _, run := range []string{
		`wormpath guard npm --log g.jsonl -- ci`,
		`"$GITHUB_WORKSPACE/bin/wormpath" guard npm -- install esbuild`,
	} {
		ex := DetectExecs(&model.Step{Run: run}, "", &model.Repo{}, no)
		if len(ex) != 1 || ex[0].Kind != ExecInstallHook {
			t.Fatalf("%q: expected one install-hook exec, got %+v", run, ex)
		}
	}
}
