package analyze

import (
	"fmt"
	"sort"
	"strings"

	"github.com/elqahtani/wormpath/internal/model"
)

// Rule describes a WormPath check.
type Rule struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Help  string `json:"help"`
	Fix   string `json:"fix"`
}

// Rules is the rule catalogue (also used for SARIF).
var Rules = []Rule{
	{"WP001", "Install-time dependency code runs in a job that can publish",
		"A package manager runs dependency lifecycle scripts (preinstall/postinstall/setup.py) in the same job that holds publishing credentials. This is exactly how Shai-Hulud stole npm tokens and re-published its victims' packages.",
		"Split the workflow: build/test in a job without publish credentials, publish from a separate job that does not install dependencies. Add --ignore-scripts (npm/yarn), use pnpm >= 10 or bun, and prefer trusted publishing (OIDC) scoped to the publish job only."},
	{"WP002", "Dependency code runs in a job that can publish (--ignore-scripts is not enough)",
		"Install hooks are disabled, but the job later executes installed dependency code (build tools, test runners, npx). A malicious version can carry its payload in module code instead of a lifecycle script.",
		"Move publishing to a job that only downloads a built artifact and verifies its provenance. Do not run build or test tooling in the job that holds publish credentials."},
	{"WP003", "actions/checkout persists a token to disk before dependency code runs",
		"actions/checkout defaults to persist-credentials: true and writes the token into .git/config. Any later dependency code can read it without memory scraping.",
		"Set `persist-credentials: false` on actions/checkout and declare minimal `permissions:` for the job."},
	{"WP004", "OIDC token minting is exposed to dependency code",
		"With `id-token: write`, every step (including dependency install scripts) can request an OIDC token and exchange it for registry trusted-publishing or cloud credentials.",
		"Grant `id-token: write` only to a dedicated publish/deploy job that does not install or run dependencies."},
	{"WP005", "Secrets reachable by dependency code",
		"Dependency code can read these secrets directly (env/disk) or from later steps of the same job (/proc/<pid>/environ, Runner.Worker memory on GitHub-hosted runners with passwordless sudo).",
		"Scope secrets to the single step that needs them and move that step to a job without dependency installation. Prefer short-lived OIDC credentials over long-lived secrets; never put registry or PAT tokens in job-level env."},
	{"WP006", "Build artifact from a dependency-executing job is published elsewhere",
		"Publishing from a separate job stops credential theft, but dependency code in the build job can still modify the artifact that gets published. The worm spreads through your package instead of your token.",
		"Build in a hardened job (no lifecycle scripts), generate build provenance (actions/attest-build-provenance, npm --provenance), and verify it in the publish job. Consider reproducible builds."},
	{"WP007", "Cache poisoning bridge into a publishing job",
		"A job running dependency code in a default-branch context can write GitHub Actions cache entries that a publishing job later restores.",
		"Do not restore caches in release/publish jobs, or key them so that untrusted jobs cannot produce matching entries."},
	{"WP008", "Self-hosted runner shared with a publishing job",
		"Dependency code on a non-ephemeral self-hosted runner can persist and wait for the next publishing job on the same runner.",
		"Use ephemeral (just-in-time) runners, or separate runner groups for publishing jobs."},
	{"WP009", "No dependency cooldown for automated updates",
		"Renovate/Dependabot can open (and auto-merge) PRs for versions published minutes ago. Worm waves are usually detected and pulled from registries within hours.",
		"Configure Renovate `minimumReleaseAge` (e.g. \"3 days\") or Dependabot `cooldown`, and do not auto-merge brand new versions."},
	{"WP010", "GITHUB_TOKEN permissions undeclared in a job running dependency code",
		"Without a `permissions:` block the token inherits the repository default, which is write-all on many older repositories and organisations.",
		"Add `permissions: contents: read` at workflow level and grant extra scopes per job only where needed."},
	{"WP011", "Pwn request: outsider-triggered workflow checks out untrusted code with secrets",
		"The workflow runs on a trigger an external contributor controls (pull_request_target / workflow_run) and checks out the pull request's head — attacker-controlled code — in a job that holds secrets, OIDC or write permissions. Unlike a fork `pull_request` run (read-only, no secrets), these events run in the base-repo context, so the untrusted code can read the credentials. This is the 'pwn request' class behind the tj-actions and many Actions supply-chain compromises.",
		"Never check out and build/run PR head code in a workflow that has secrets. Split it: a `pull_request` (fork-safe, no secrets) job builds/tests the untrusted code; a separate trusted job handles anything needing secrets using only data (not code) from the PR. If the PR code must run with secrets, gate it behind an approval `environment` AND pin the exact reviewed SHA."},
	{"WP012", "TOCTOU: comment/label-gated privileged job checks out a mutable PR ref",
		"A privileged job (secrets / OIDC / write) is triggered or authorized by a maintainer comment or label, but then checks out a pull-request head that is resolved at run time (from an earlier job's output, a `pull/<N>/head` fetch, or the head ref) rather than the exact SHA the maintainer reviewed. An attacker can push a new commit after the authorizing comment but before the checkout, so unreviewed code runs with the credential. WormPath cannot see authorization logic that lives in shell scripts, so verify the gate; the risk is the mutable ref itself.",
		"Bind execution to the exact SHA that was present when the maintainer authorized it (e.g. require the reviewed 40-hex SHA in the command and abort unless it equals the fetched head). Never trust the git committer/author date as a push time. Prefer a label event payload's head SHA, pinned immediately, with the label removed on every new commit."},
}

// RuleByID returns a rule.
func RuleByID(id string) Rule {
	for _, r := range Rules {
		if r.ID == id {
			return r
		}
	}
	return Rule{ID: id}
}

// Finding is a single reported issue.
type Finding struct {
	RuleID   string   `json:"ruleId"`
	Severity string   `json:"severity"` // critical | high | medium | low
	Title    string   `json:"title"`
	Message  string   `json:"message"`
	Repo     string   `json:"repo"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Job      string   `json:"job,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// SevRank orders severities (lower is worse).
func SevRank(s string) int { return sevRank[s] }

// Findings produces findings for jobs and repos.
func Findings(repos []*model.Repo, jobs []*JobAnalysis, g *Graph) []Finding {
	var out []Finding
	add := func(rule, sev string, ja *JobAnalysis, line int, msg string, ev ...string) {
		f := Finding{RuleID: rule, Severity: sev, Title: RuleByID(rule).Title, Message: msg, Evidence: ev}
		if ja != nil {
			f.Repo, f.File, f.Job = ja.Repo.Name, ja.Workflow.File, ja.Job.ID
			if line == 0 {
				line = ja.Job.Line
			}
		}
		f.Line = line
		out = append(out, f)
	}
	execEvidence := func(ja *JobAnalysis) []string {
		var ev []string
		for _, e := range ja.Active {
			l := fmt.Sprintf("line %d: %s [%s]", stepLine(e.Step), e.String(), e.Kind)
			if e.Note != "" {
				l += " - " + e.Note
			}
			ev = append(ev, l)
		}
		for _, e := range ja.Execs {
			if e.Mitigated != "" {
				ev = append(ev, fmt.Sprintf("line %d: %s - lifecycle scripts disabled (%s)", stepLine(e.Step), e.String(), e.Mitigated))
			}
		}
		return ev
	}

	for _, ja := range jobs {
		if !ja.HasActiveExec() {
			continue
		}
		first := ja.Active[0]
		hookActive := false
		for _, e := range ja.Active {
			if e.Kind == ExecInstallHook {
				hookActive = true
				first = e
				break
			}
		}
		// WP001 / WP002
		if reach, names := ja.PublishReach(); reach != "" {
			tg := refsString(ja.Targets)
			ev := execEvidence(ja)
			ev = append(ev, "publishes: "+tg, "credentials: "+strings.Join(names, ", ")+" ("+string(reach)+")")
			if hookActive {
				sev := "high"
				if reach == ReachDirect {
					sev = "critical"
				}
				add("WP001", sev, ja, stepLine(first.Step), fmt.Sprintf(
					"Dependency install scripts run in job %q, which publishes %s. A malicious dependency can steal %s (%s) and publish a trojanized version.",
					ja.Job.ID, tg, strings.Join(names, ", "), reach), ev...)
			} else {
				why := "Lifecycle scripts are disabled, but dependency code still executes"
				mitigated := false
				for _, e := range ja.Execs {
					if e.Kind == ExecInstallHook && e.Mitigated != "" {
						mitigated = true
					}
				}
				if !mitigated {
					why = "No install step is visible in this job (composite action or restored cache), but dependency code executes"
				}
				add("WP002", "high", ja, stepLine(first.Step), fmt.Sprintf(
					"%s (%s) in job %q, which publishes %s.", why, first.Command, ja.Job.ID, tg), ev...)
			}
		}
		// WP003
		if ja.PersistedAt >= 0 {
			for _, e := range ja.Active {
				if e.Step.Index > ja.PersistedAt {
					wp := ja.WritePerms()
					sev := "low"
					if len(wp) > 0 {
						sev = "medium"
					}
					if contains(wp, "contents") || contains(wp, "write-all") {
						sev = "high"
					}
					if len(wp) == 0 {
						wp = []string{"none (read-only)"}
					}
					tok := "GITHUB_TOKEN"
					for _, c := range ja.Creds {
						if c.scope == "after" && c.step == ja.PersistedAt {
							tok = c.Name
						}
					}
					if tok != "GITHUB_TOKEN" {
						sev = "high"
					}
					add("WP003", sev, ja, ja.Job.Steps[ja.PersistedAt].Line, fmt.Sprintf(
						"actions/checkout stores %s in .git/config; %s runs afterwards and can read it (token write scopes: %s).",
						tok, e.String(), strings.Join(wp, ", ")))
					break
				}
			}
		}
		// WP004
		if ja.OIDC {
			add("WP004", "high", ja, stepLine(first.Step), fmt.Sprintf(
				"Job %q has id-token: write and runs dependency code; that code can mint OIDC tokens for trusted publishing or cloud roles.", ja.Job.ID),
				execEvidence(ja)...)
		}
		// WP005
		_, pubNames := ja.PublishReach()
		pub := map[string]bool{}
		for _, n := range pubNames {
			pub[n] = true
		}
		var ev []string
		sev := ""
		for _, rc := range ja.ReachableCreds() {
			if pub[rc.Name] || rc.Kind == "oidc" {
				continue
			}
			ev = append(ev, fmt.Sprintf("%s [%s] %s via %s", rc.Name, rc.Kind, rc.Reach, rc.Source))
			s := "medium"
			switch rc.Kind {
			case "github-pat", "cloud", "ssh-key", "npm-publish", "pypi-publish", "container-push":
				s = "high"
			}
			if sev == "" || SevRank(s) < SevRank(sev) {
				sev = s
			}
		}
		if len(ev) > 0 {
			add("WP005", sev, ja, stepLine(first.Step), fmt.Sprintf(
				"%d secret(s) reachable by dependency code in job %q.", len(ev), ja.Job.ID), ev...)
		}
		// WP010
		if ja.Perms == nil {
			add("WP010", "low", ja, 0, fmt.Sprintf("Job %q runs dependency code and does not declare GITHUB_TOKEN permissions.", ja.Job.ID))
		}
	}

	// Bridge findings from graph edges.
	for _, e := range g.Edges {
		var rule string
		switch e.Kind {
		case EdgeArtifactPoison:
			rule = "WP006"
		case EdgeCachePoison:
			rule = "WP007"
		case EdgeRunnerPersist:
			rule = "WP008"
		default:
			continue
		}
		var ja *JobAnalysis
		for _, j := range jobs {
			if "job:"+j.ID() == e.From {
				ja = j
			}
		}
		to := g.Node(e.To)
		add(rule, "medium", ja, 0, fmt.Sprintf("%s → %s %s: %s", ja.Job.ID, to.Sub, to.Label, e.Detail))
	}

	// WP011 / WP012: outsider-triggerable code execution and comment/label TOCTOU.
	out = append(out, OutsiderFindings(jobs)...)

	// WP009 per repo that runs dependency code.
	for _, r := range repos {
		runs := false
		for _, ja := range jobs {
			if ja.Repo == r && ja.HasActiveExec() {
				runs = true
			}
		}
		if runs && !r.RenovateCooldown {
			out = append(out, Finding{RuleID: "WP009", Severity: "low", Title: RuleByID("WP009").Title, Repo: r.Name,
				File: "renovate.json / .github/dependabot.yml", Line: 1,
				Message: "No release-age cooldown found for automated dependency updates."})
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		if SevRank(out[i].Severity) != SevRank(out[j].Severity) {
			return SevRank(out[i].Severity) < SevRank(out[j].Severity)
		}
		if out[i].Repo != out[j].Repo {
			return out[i].Repo < out[j].Repo
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func stepLine(s *model.Step) int {
	if s.RunLine > 0 {
		return s.RunLine
	}
	return s.Line
}

func refsString(rs []model.PackageRef) string {
	var parts []string
	for _, r := range rs {
		parts = append(parts, r.String())
	}
	return strings.Join(parts, ", ")
}
