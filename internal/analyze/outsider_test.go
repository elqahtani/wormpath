package analyze

import (
	"strings"
	"testing"

	"github.com/elqahtani/wormpath/internal/ghactions"
	"github.com/elqahtani/wormpath/internal/model"
)

func outsiderFindings(t *testing.T, yml string) []Finding {
	t.Helper()
	wf, err := ghactions.Parse("r", ".github/workflows/x.yml", []byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	repo := &model.Repo{Name: "r", Workflows: []*model.Workflow{wf}}
	return OutsiderFindings(Analyze([]*model.Repo{repo}))
}

func hasFinding(fs []Finding, rule, sev string) bool {
	for _, f := range fs {
		if f.RuleID == rule && (sev == "" || f.Severity == sev) {
			return true
		}
	}
	return false
}

func TestWP011PwnRequest(t *testing.T) {
	// pull_request_target checks out the fork head and runs it, with a cloud secret in the job.
	fs := outsiderFindings(t, `
on:
  pull_request_target:
    types: [opened, synchronize]
permissions: {contents: read}
jobs:
  test:
    runs-on: ubuntu-latest
    env: {AWS_ACCESS_KEY_ID: "${{ secrets.AWS_ACCESS_KEY_ID }}"}
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.event.pull_request.head.sha }}"}
      - run: npm ci && npm test
`)
	if !hasFinding(fs, "WP011", "critical") {
		t.Fatalf("expected WP011 critical, got %+v", fs)
	}
}

func TestWP011HighWithoutHotCred(t *testing.T) {
	// outsider trigger + checkout head + only contents:write (no secret) -> high, not critical.
	fs := outsiderFindings(t, `
on: [pull_request_target]
permissions: {contents: write}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.head_ref }}"}
      - run: make build
`)
	if !hasFinding(fs, "WP011", "high") {
		t.Fatalf("expected WP011 high, got %+v", fs)
	}
	if hasFinding(fs, "WP011", "critical") {
		t.Fatalf("should not be critical without a hot credential: %+v", fs)
	}
}

func TestWP012CommentTOCTOU(t *testing.T) {
	// GDC-shaped: issue_comment gate, integration job checks out a run-time-resolved head
	// with a staging SA key present.
	fs := outsiderFindings(t, `
on:
  issue_comment:
    types: [created]
jobs:
  precheck:
    runs-on: ubuntu-latest
    outputs: {pr_head_sha: "${{ steps.gate.outputs.sha }}"}
    steps:
      - run: echo gate
  integration:
    needs: [precheck]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ needs.precheck.outputs.pr_head_sha }}"}
      - run: ./scripts/run.sh
        env: {GDC_SA_KEY: "${{ secrets.GDC_CAS_STAGING_SA_KEY }}"}
`)
	if !hasFinding(fs, "WP012", "high") {
		t.Fatalf("expected WP012 high (comment TOCTOU), got %+v", fs)
	}
	if hasFinding(fs, "WP011", "") {
		t.Fatalf("comment-gated case should be WP012, not WP011: %+v", fs)
	}
}

func TestWP012InlinePullFetch(t *testing.T) {
	// issue_comment gate that fetches pull/<N>/head inline in a run script.
	fs := outsiderFindings(t, `
on: [issue_comment]
jobs:
  run-it:
    runs-on: ubuntu-latest
    env: {NPM_TOKEN: "${{ secrets.NPM_TOKEN }}"}
    steps:
      - run: |
          git fetch origin pull/${PR}/head
          git checkout FETCH_HEAD
      - run: npm ci && npm test
`)
	if !hasFinding(fs, "WP012", "") {
		t.Fatalf("expected WP012 for inline pull/<N>/head fetch, got %+v", fs)
	}
}

func TestOutsiderNoFalsePositives(t *testing.T) {
	// 1) fork pull_request (read-only, no secrets) checking out head: NOT outsider-privileged.
	fs := outsiderFindings(t, `
on: [pull_request]
permissions: {contents: read}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.event.pull_request.head.sha }}"}
      - run: npm ci
`)
	if len(fs) != 0 {
		t.Fatalf("pull_request (not _target) should not fire: %+v", fs)
	}

	// 2) pull_request_target but checks out the BASE (no ref / trusted) with a secret: safe pattern.
	fs = outsiderFindings(t, `
on: [pull_request_target]
jobs:
  j:
    runs-on: ubuntu-latest
    env: {TOK: "${{ secrets.NPM_TOKEN }}"}
    steps:
      - uses: actions/checkout@v4
      - run: echo label only
`)
	if len(fs) != 0 {
		t.Fatalf("pull_request_target without untrusted checkout should not fire: %+v", fs)
	}

	// 3) pull_request_target + untrusted checkout but no secrets and read-only token: skip.
	fs = outsiderFindings(t, `
on: [pull_request_target]
permissions: {contents: read}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.event.pull_request.head.ref }}"}
      - run: echo hi
`)
	if len(fs) != 0 {
		t.Fatalf("no-privilege job should not fire: %+v", fs)
	}
}

func TestOutsiderRulesRegistered(t *testing.T) {
	for _, id := range []string{"WP011", "WP012"} {
		if r := RuleByID(id); r.Title == "" || !strings.Contains(r.Help, " ") {
			t.Fatalf("rule %s not registered with help text", id)
		}
	}
}
