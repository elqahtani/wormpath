package analyze

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/elqahtani/wormpath/internal/model"
)

// WP011 / WP012 look for the bugs that actually pay a bounty: an *external* contributor
// (no write access) causing code execution or credential access without a maintainer
// approving their actual code. The latent rules (WP001-WP010) need a dependency to be
// compromised first; these two need only an open pull request.

// attackerHeadRe matches a checkout `ref:` the PR author directly controls (fork head).
var attackerHeadRe = regexp.MustCompile(
	`github\.event\.pull_request\.head\.(sha|ref)` +
		`|github\.event\.workflow_run\.head_(sha|branch|commit)` +
		`|github\.head_ref` +
		`|github\.event\.pull_request\.merge_commit_sha`)

// runtimeHeadRe matches a checkout `ref:` resolved at run time from an earlier job's
// output (a gate job re-read the PR head) — the TOCTOU window the GDC finding exploited.
var runtimeHeadRe = regexp.MustCompile(`needs\.[A-Za-z0-9_-]+\.outputs\.[A-Za-z0-9_.-]*(?i:sha|ref|head)`)

// prFetchRe matches a run-script that fetches PR/fork code at run time.
var prFetchRe = regexp.MustCompile(`(?i)git\s+fetch[^\n]*(?:pull/|head_ref|head\.sha)|gh\s+pr\s+checkout|refs/pull/`)

type untrustedCO struct {
	step    *model.Step
	ref     string // the ref expression or run snippet
	runtime bool   // true = resolved at run time (gate re-read) -> TOCTOU flavour
}

// findUntrustedCheckout returns the first step in the job that brings untrusted PR code
// into the workspace, if any.
func findUntrustedCheckout(j *model.Job) *untrustedCO {
	for _, s := range j.Steps {
		u := strings.ToLower(strings.SplitN(s.Uses, "@", 2)[0])
		if u == "actions/checkout" {
			if r := strings.TrimSpace(s.With["ref"]); r != "" {
				switch {
				case attackerHeadRe.MatchString(r):
					return &untrustedCO{step: s, ref: r, runtime: false}
				case runtimeHeadRe.MatchString(r):
					return &untrustedCO{step: s, ref: r, runtime: true}
				}
			}
			continue
		}
		if s.Run != "" && prFetchRe.MatchString(s.Run) {
			return &untrustedCO{step: s, ref: "run: " + firstLine(s.Run), runtime: true}
		}
	}
	return nil
}

// outsiderPrivilege lists why a job is worth attacking (what untrusted code could reach),
// and whether any high-value credential is present.
func outsiderPrivilege(ja *JobAnalysis) (reasons []string, hot bool) {
	if ja.OIDC {
		reasons = append(reasons, "id-token: write (OIDC → cloud/registry credentials)")
		hot = true
	}
	if len(ja.Publishes) > 0 {
		reasons = append(reasons, "publishes "+refsString(ja.Targets))
		hot = true
	}
	if ja.Job.SecretsInherit {
		reasons = append(reasons, "secrets: inherit (all repo/org secrets)")
		hot = true
	}
	seen := map[string]bool{}
	for _, c := range ja.Creds {
		if c.scope == "runner" || c.Kind == "oidc" {
			continue
		}
		if c.Kind == "github-token" && c.Name == "GITHUB_TOKEN" {
			continue
		}
		if seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		reasons = append(reasons, "secret "+c.Name+" ["+c.Kind+"]")
		switch c.Kind {
		case "cloud", "github-pat", "npm-publish", "pypi-publish", "container-push", "ssh-key":
			hot = true
		}
	}
	for _, w := range ja.WritePerms() {
		if strings.HasPrefix(w, "undeclared") {
			continue
		}
		reasons = append(reasons, "GITHUB_TOKEN "+w+": write")
	}
	return reasons, hot
}

// OutsiderFindings emits WP011 (pwn request) and WP012 (comment/label TOCTOU).
func OutsiderFindings(jobs []*JobAnalysis) []Finding {
	var out []Finding
	for _, ja := range jobs {
		var auto, comment bool
		for _, t := range ja.Workflow.Triggers {
			switch t {
			case "pull_request_target", "workflow_run":
				auto = true
			case "issue_comment", "issues":
				comment = true
			}
		}
		if !auto && !comment {
			continue
		}
		co := findUntrustedCheckout(ja.Job)
		if co == nil {
			continue
		}
		reasons, hot := outsiderPrivilege(ja)
		if len(reasons) == 0 {
			continue // read-only, no secrets — not worth a report
		}

		line := ja.Job.Line
		if co.step != nil {
			line = co.step.Line
		}
		trig := strings.Join(outsiderTrigs(ja.Workflow.Triggers), ", ")
		execNote := "untrusted code is checked out in this job"
		if ja.HasActiveExec() {
			execNote = "untrusted code is checked out and executed here (build/test/dependency code runs)"
		}
		ev := []string{
			"triggers: " + trig,
			fmt.Sprintf("checkout ref: %s", co.ref),
			"privilege: " + strings.Join(reasons, "; "),
			"note: verify there is no maintainer-authorization gate (WormPath does not parse shell-script gates or job `if:` conditions)",
		}

		// WP012 TOCTOU: a maintainer comment/label authorizes, or the head is re-resolved
		// at run time from a gate job — the reviewed code and the executed code can differ.
		if comment || co.runtime {
			f := Finding{
				RuleID: "WP012", Severity: "high", Title: RuleByID("WP012").Title,
				Repo: ja.Repo.Name, File: ja.Workflow.File, Job: ja.Job.ID, Line: line,
				Message: fmt.Sprintf(
					"Job %q (triggers: %s) checks out a pull-request head resolved at run time (%s); %s. A maintainer authorizes the run, but the head can change between authorization and checkout (TOCTOU), so unreviewed code runs with: %s.",
					ja.Job.ID, trig, co.ref, execNote, strings.Join(reasons, ", ")),
				Evidence: ev,
			}
			out = append(out, f)
		}

		// WP011 pwn request: an auto trigger (no human) checks out the attacker's head directly.
		if auto && !co.runtime {
			sev := "high"
			if hot {
				sev = "critical"
			}
			f := Finding{
				RuleID: "WP011", Severity: sev, Title: RuleByID("WP011").Title,
				Repo: ja.Repo.Name, File: ja.Workflow.File, Job: ja.Job.ID, Line: line,
				Message: fmt.Sprintf(
					"Workflow runs on %s (triggerable by any external contributor, in the base-repo context with secrets) and job %q checks out the PR head %s; %s. No approval of the PR's actual code is required, so an outside attacker gains: %s.",
					trig, ja.Job.ID, co.ref, execNote, strings.Join(reasons, ", ")),
				Evidence: ev,
			}
			out = append(out, f)
		}
	}
	return out
}

func outsiderTrigs(ts []string) []string {
	var out []string
	for _, t := range ts {
		switch t {
		case "pull_request_target", "workflow_run", "issue_comment", "issues":
			out = append(out, t)
		}
	}
	return out
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 80 {
		s = s[:77] + "..."
	}
	return s
}
