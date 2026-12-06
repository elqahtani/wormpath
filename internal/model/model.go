// Package model holds the data types shared by collectors, the analyzer and reporters.
package model

// Ecosystem identifies a package registry.
type Ecosystem string

const (
	NPM    Ecosystem = "npm"
	PyPI   Ecosystem = "pypi"
	Docker Ecosystem = "docker"
)

// PackageRef is a package in a registry, e.g. npm:@lab/ui-lib.
type PackageRef struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
}

func (p PackageRef) String() string { return string(p.Ecosystem) + ":" + p.Name }

// Manifest is one dependency manifest found in a repository.
type Manifest struct {
	Path           string            `json:"path"` // relative to repo root
	Ecosystem      Ecosystem         `json:"ecosystem"`
	Defines        *PackageRef       `json:"defines,omitempty"` // package this manifest publishes, if any
	Deps           []PackageRef      `json:"deps"`
	PackageManager string            `json:"packageManager,omitempty"` // e.g. "pnpm@10.2.0" from package.json
	Scripts        map[string]string `json:"-"`                        // package.json scripts
}

// Repo is a repository checked out (or collected) on disk.
type Repo struct {
	Name      string      `json:"name"`
	Path      string      `json:"-"`
	Manifests []Manifest  `json:"manifests"`
	Workflows []*Workflow `json:"-"`
	// Mitigations discovered from repo-level config files.
	NpmIgnoreScripts  bool `json:"npmIgnoreScripts"`  // .npmrc ignore-scripts=true
	YarnScriptsOff    bool `json:"yarnScriptsOff"`    // .yarnrc.yml enableScripts: false
	RenovateCooldown  bool `json:"renovateCooldown"`  // minimumReleaseAge configured
	DependabotPresent bool `json:"dependabotPresent"` // .github/dependabot.yml
}

// Workflow is a parsed GitHub Actions workflow file.
type Workflow struct {
	Repo        string            `json:"repo"`
	File        string            `json:"file"` // relative path, e.g. .github/workflows/release.yml
	Name        string            `json:"name"`
	Triggers    []string          `json:"triggers"`
	Permissions *Permissions      `json:"permissions,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Jobs        []*Job            `json:"jobs"`
}

// Permissions is a GITHUB_TOKEN permissions block. Nil means "not declared".
type Permissions struct {
	All    string            `json:"all,omitempty"` // "read-all" / "write-all" shorthand
	Scopes map[string]string `json:"scopes,omitempty"`
}

// Level returns the access level for a scope ("write", "read", "none").
func (p *Permissions) Level(scope string) string {
	if p == nil {
		return ""
	}
	switch p.All {
	case "write-all":
		return "write"
	case "read-all":
		return "read"
	}
	if v, ok := p.Scopes[scope]; ok {
		return v
	}
	return "none"
}

// Job is one job within a workflow.
type Job struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Line           int               `json:"line"`
	RunsOn         []string          `json:"runsOn"`
	SelfHosted     bool              `json:"selfHosted"`
	Permissions    *Permissions      `json:"permissions,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Needs          []string          `json:"needs,omitempty"`
	Steps          []*Step           `json:"steps"`
	UsesWorkflow   string            `json:"usesWorkflow,omitempty"` // reusable workflow call
	SecretsInherit bool              `json:"secretsInherit,omitempty"`
	WorkingDir     string            `json:"workingDir,omitempty"`
}

// Step is one step within a job.
type Step struct {
	Index      int               `json:"index"`
	Name       string            `json:"name"`
	Line       int               `json:"line"`
	Uses       string            `json:"uses,omitempty"`
	Run        string            `json:"run,omitempty"`
	RunLine    int               `json:"runLine,omitempty"`
	With       map[string]string `json:"with,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	WorkingDir string            `json:"workingDir,omitempty"`
}

// Label returns a human readable label for the step.
func (s *Step) Label() string {
	if s.Name != "" {
		return s.Name
	}
	if s.Uses != "" {
		return s.Uses
	}
	r := s.Run
	for i, c := range r {
		if c == '\n' {
			r = r[:i]
			break
		}
	}
	if len(r) > 60 {
		r = r[:57] + "..."
	}
	return r
}
