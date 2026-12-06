// Package analyze turns repositories into worm-propagation findings and a propagation graph.
package analyze

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/elqahtani/wormpath/internal/model"
)

// Reach describes how dependency code can obtain a credential.
type Reach string

const (
	// ReachDirect: the credential is in the environment or on disk of the step that runs dependency code.
	ReachDirect Reach = "direct"
	// ReachSameJob: the credential is only present in a later/earlier step of the same job. Dependency
	// code can still obtain it: a background process can read /proc/<pid>/environ of later steps
	// (same uid), and GitHub-hosted runners grant passwordless sudo, so Runner.Worker memory is
	// readable (the technique used in the tj-actions/changed-files compromise, CVE-2025-30066).
	ReachSameJob Reach = "same-job"
)

func betterReach(a, b Reach) Reach {
	if a == ReachDirect || b == ReachDirect {
		return ReachDirect
	}
	if a == "" {
		return b
	}
	return a
}

// Cred is a credential present somewhere in a job.
type Cred struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Source string `json:"source"` // where it lives: job env, step env, .git/config, OIDC ...
	scope  string // "job" | "step" | "after"
	step   int
}

// reachFrom computes how an exec at step j reaches this credential.
func (c Cred) reachFrom(j int) Reach {
	switch c.scope {
	case "job":
		return ReachDirect
	case "step":
		if c.step == j {
			return ReachDirect
		}
	case "after":
		if j > c.step {
			return ReachDirect
		}
	}
	return ReachSameJob
}

// JobAnalysis is everything WormPath knows about one job.
type JobAnalysis struct {
	Repo        *model.Repo
	Workflow    *model.Workflow
	Job         *model.Job
	Execs       []Exec    // all detected execution points (including mitigated)
	Active      []Exec    // execution points that actually run dependency code
	Publishes   []Publish // publish steps
	Creds       []Cred
	OIDC        bool
	Perms       *model.Permissions // effective GITHUB_TOKEN permissions; nil = undeclared
	Targets     []model.PackageRef // what this job publishes
	Consumes    []model.PackageRef // dependencies this job installs (from manifests)
	UsesCache   bool
	Uploads     []string
	Downloads   []string
	DefaultCtx  bool // runs in a default-branch context (can write shared caches)
	PersistedAt int  // index of first checkout that persists credentials (-1 none)
}

// ID is a stable identifier for the job.
func (ja *JobAnalysis) ID() string {
	return ja.Repo.Name + ":" + ja.Workflow.File + "#" + ja.Job.ID
}

// Short is a compact label.
func (ja *JobAnalysis) Short() string {
	return ja.Repo.Name + "/" + path.Base(ja.Workflow.File) + ":" + ja.Job.ID
}

// HasActiveExec reports whether dependency code runs in this job.
func (ja *JobAnalysis) HasActiveExec() bool { return len(ja.Active) > 0 }

// PublishReach returns the best reach from any active exec to the credentials used for publishing,
// plus the names of those credentials.
func (ja *JobAnalysis) PublishReach() (Reach, []string) {
	if len(ja.Publishes) == 0 || len(ja.Active) == 0 {
		return "", nil
	}
	var reach Reach
	names := map[string]bool{}
	for _, p := range ja.Publishes {
		creds := ja.publishCreds(p)
		if len(creds) == 0 {
			// The job publishes, so the credential is in the job even if we can't name it.
			names["(implicit publish credential)"] = true
			reach = betterReach(reach, ReachSameJob)
			continue
		}
		for _, c := range creds {
			names[c.Name] = true
			for _, e := range ja.Active {
				reach = betterReach(reach, c.reachFrom(e.Step.Index))
			}
		}
	}
	return reach, sortedSet(names)
}

func (ja *JobAnalysis) publishCreds(p Publish) []Cred {
	var out []Cred
	want := map[model.Ecosystem]string{model.NPM: "npm-publish", model.PyPI: "pypi-publish", model.Docker: "container-push"}[p.Ecosystem]
	for _, c := range ja.Creds {
		switch {
		case c.Kind == "oidc" && p.UsesOIDC:
			out = append(out, c)
		case c.scope == "step" && c.step == p.Step.Index && c.Kind != "github-token":
			out = append(out, c)
		case c.Kind == want:
			out = append(out, c)
		case c.Kind == "github-token" && p.Ecosystem == model.Docker:
			// ghcr.io pushes commonly use GITHUB_TOKEN with packages: write
			if ja.Perms.Level("packages") == "write" {
				out = append(out, c)
			}
		}
	}
	return out
}

// Analyze builds job analyses for all repos.
func Analyze(repos []*model.Repo) []*JobAnalysis {
	var out []*JobAnalysis
	for _, r := range repos {
		for _, wf := range r.Workflows {
			for _, j := range wf.Jobs {
				out = append(out, analyzeJob(r, wf, j))
			}
		}
	}
	return out
}

func truthy(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "true" || v == "1" || v == "yes"
}

func analyzeJob(r *model.Repo, wf *model.Workflow, j *model.Job) *JobAnalysis {
	ja := &JobAnalysis{Repo: r, Workflow: wf, Job: j, PersistedAt: -1}
	ja.Perms = j.Permissions
	if ja.Perms == nil {
		ja.Perms = wf.Permissions
	}
	ja.OIDC = ja.Perms.Level("id-token") == "write"
	for _, t := range wf.Triggers {
		if t != "pull_request" && t != "merge_group" {
			ja.DefaultCtx = true
		}
	}

	addCred := func(name, kind, source, scope string, step int) {
		for _, c := range ja.Creds {
			if c.Name == name && c.scope == scope && c.step == step {
				return
			}
		}
		ja.Creds = append(ja.Creds, Cred{Name: name, Kind: kind, Source: source, scope: scope, step: step})
	}
	// workflow + job env secrets are visible to every step.
	for _, envMap := range []map[string]string{wf.Env, j.Env} {
		for k, v := range envMap {
			for _, s := range SecretRefs(v) {
				addCred(s, CredKind(s), "job env "+k, "job", -1)
			}
		}
	}
	if j.SecretsInherit {
		addCred("(all repository/org secrets via secrets: inherit)", "secret", "reusable workflow", "job", -1)
	}
	if ja.OIDC {
		addCred("OIDC token (id-token: write)", "oidc", "ACTIONS_ID_TOKEN_REQUEST_* env in every step", "job", -1)
	}
	// GITHUB_TOKEN always exists for the job (held by the runner).
	addCred("GITHUB_TOKEN", "github-token", "runner", "runner", -1)

	envTrue := func(s *model.Step) func(string) bool {
		return func(k string) bool {
			return truthy(s.Env[k]) || truthy(j.Env[k]) || truthy(wf.Env[k])
		}
	}

	installed := map[model.Ecosystem]bool{}
	for _, s := range j.Steps {
		// credentials referenced by this step
		for k, v := range s.Env {
			for _, sec := range SecretRefs(v) {
				addCred(sec, CredKind(sec), "step env "+k+" ("+s.Label()+")", "step", s.Index)
			}
		}
		for k, v := range s.With {
			for _, sec := range SecretRefs(v) {
				addCred(sec, CredKind(sec), "input "+k+" ("+s.Label()+")", "step", s.Index)
			}
		}
		for _, sec := range SecretRefs(s.Run) {
			addCred(sec, CredKind(sec), "inline in run ("+s.Label()+")", "step", s.Index)
		}
		uses := strings.ToLower(strings.SplitN(s.Uses, "@", 2)[0])
		if uses == "actions/checkout" && !strings.EqualFold(strings.TrimSpace(s.With["persist-credentials"]), "false") {
			tok := "GITHUB_TOKEN"
			if refs := SecretRefs(s.With["token"]); len(refs) > 0 {
				tok = refs[0]
			}
			addCred(tok, CredKind(tok), ".git/config http.extraheader (actions/checkout persist-credentials)", "after", s.Index)
			if ja.PersistedAt < 0 {
				ja.PersistedAt = s.Index
			}
		}
		if cloud := CloudAuthAction(s.Uses); cloud != "" {
			addCred(cloud+" credentials ("+s.Uses+")", "cloud", "exported to env/disk for later steps", "after", s.Index)
		}
		if uses == "actions/cache" || uses == "actions/cache/restore" ||
			((uses == "actions/setup-node" || uses == "actions/setup-python" || uses == "actions/setup-go" || uses == "actions/setup-java") && s.With["cache"] != "") {
			ja.UsesCache = true
		}
		if strings.HasPrefix(uses, "actions/upload-artifact") {
			ja.Uploads = append(ja.Uploads, s.With["name"])
		}
		if strings.HasPrefix(uses, "actions/download-artifact") {
			ja.Downloads = append(ja.Downloads, s.With["name"])
		}

		for _, e := range DetectExecs(s, j.WorkingDir, r, envTrue(s)) {
			ja.Execs = append(ja.Execs, e)
			switch {
			case e.Kind == ExecInstallHook:
				installed[e.Ecosystem] = true
				if e.Mitigated == "" {
					ja.Active = append(ja.Active, e)
				}
				ja.Consumes = append(ja.Consumes, consumes(r, e)...)
			case e.Kind == ExecRun && (installed[e.Ecosystem] || strings.Contains(e.Note, "downloads") || pmScript(e.Tool)):
				// package-manager script runners imply node_modules exist, even when the install
				// happened inside a composite action or a restored cache we cannot see.
				ja.Active = append(ja.Active, e)
			}
		}
		for _, p := range DetectPublishes(s, j.WorkingDir, ja.OIDC, r) {
			ja.Publishes = append(ja.Publishes, p)
			ja.Targets = append(ja.Targets, targets(r, p)...)
		}
	}
	ja.Targets = uniqRefs(ja.Targets)
	ja.Consumes = uniqRefs(ja.Consumes)
	return ja
}

func pmScript(tool string) bool {
	return tool == "npm" || tool == "pnpm" || tool == "yarn" || tool == "bun"
}

func underDir(file, dir string) bool {
	if dir == "" {
		return true
	}
	return file == dir || strings.HasPrefix(file, dir+"/")
}

// consumes returns the dependencies installed by an install step.
func consumes(r *model.Repo, e Exec) []model.PackageRef {
	var out []model.PackageRef
	for _, m := range r.Manifests {
		if m.Ecosystem != e.Ecosystem {
			continue
		}
		mdir := path.Dir(m.Path)
		if mdir == "." {
			mdir = ""
		}
		if len(e.ReqFiles) > 0 {
			for _, f := range e.ReqFiles {
				if f == m.Path {
					out = append(out, m.Deps...)
				}
			}
			continue
		}
		if underDir(mdir, e.Dir) {
			out = append(out, m.Deps...)
		}
	}
	return out
}

// targets returns what a publish step publishes.
func targets(r *model.Repo, p Publish) []model.PackageRef {
	if p.Ecosystem == model.Docker {
		return []model.PackageRef{{Ecosystem: model.Docker, Name: r.Name}}
	}
	var exact, all []model.PackageRef
	for _, m := range r.Manifests {
		if m.Ecosystem != p.Ecosystem || m.Defines == nil {
			continue
		}
		mdir := path.Dir(m.Path)
		if mdir == "." {
			mdir = ""
		}
		if mdir == p.Dir {
			exact = append(exact, *m.Defines)
		}
		all = append(all, *m.Defines)
	}
	if len(exact) > 0 {
		return exact
	}
	if len(all) > 0 {
		return all
	}
	return []model.PackageRef{{Ecosystem: p.Ecosystem, Name: r.Name + " (unnamed " + string(p.Ecosystem) + " package)"}}
}

func uniqRefs(in []model.PackageRef) []model.PackageRef {
	seen := map[string]bool{}
	var out []model.PackageRef
	for _, r := range in {
		if !seen[r.String()] {
			seen[r.String()] = true
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ReachableCreds returns credentials (other than publish credentials) that dependency code can reach,
// with the best reach for each.
func (ja *JobAnalysis) ReachableCreds() []ReachedCred {
	if len(ja.Active) == 0 {
		return nil
	}
	best := map[string]*ReachedCred{}
	var order []string
	for _, c := range ja.Creds {
		if c.Kind == "github-token" && (c.scope == "runner" || c.Name == "GITHUB_TOKEN") {
			continue // reported via token permissions (WP003 / abuses-GITHUB_TOKEN edge)
		}
		var r Reach
		for _, e := range ja.Active {
			r = betterReach(r, c.reachFrom(e.Step.Index))
		}
		key := c.Name + "|" + c.Kind
		if b, ok := best[key]; ok {
			b.Reach = betterReach(b.Reach, r)
			if r == ReachDirect {
				b.Source = c.Source
			}
			continue
		}
		best[key] = &ReachedCred{Name: c.Name, Kind: c.Kind, Source: c.Source, Reach: r}
		order = append(order, key)
	}
	out := make([]ReachedCred, 0, len(order))
	for _, k := range order {
		out = append(out, *best[k])
	}
	return out
}

// ReachedCred is a credential with the reach dependency code has to it.
type ReachedCred struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Reach  Reach  `json:"reach"`
}

// WritePerms lists GITHUB_TOKEN write scopes ("unknown" when permissions are undeclared).
func (ja *JobAnalysis) WritePerms() []string {
	if ja.Perms == nil {
		return []string{"undeclared (repository default; write-all on older repos/orgs)"}
	}
	if ja.Perms.All == "write-all" {
		return []string{"write-all"}
	}
	var out []string
	for k, v := range ja.Perms.Scopes {
		if v == "write" && k != "id-token" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (e Exec) String() string {
	s := fmt.Sprintf("%s (%s)", e.Command, e.Tool)
	if e.Dir != "" {
		s += " in " + e.Dir + "/"
	}
	return s
}
