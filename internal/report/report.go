// Package report renders scan results as text, JSON, SARIF and HTML.
package report

import (
	"github.com/elqahtani/wormpath/internal/analyze"
	"github.com/elqahtani/wormpath/internal/model"
)

// Version is the tool version shown in reports.
var Version = "0.1.0"

// Result bundles everything a reporter needs.
type Result struct {
	Version     string                 `json:"version"`
	Summary     Summary                `json:"summary"`
	Findings    []analyze.Finding      `json:"findings"`
	Chains      []analyze.Chain        `json:"chains"`
	EntryPoints []analyze.PatientZero  `json:"entryPoints"`
	Graph       *analyze.Graph         `json:"graph"`
	Repos       []*model.Repo          `json:"repos"`
	Warnings    []string               `json:"warnings,omitempty"`
	Jobs        []*analyze.JobAnalysis `json:"-"`
}

// Summary holds headline numbers.
type Summary struct {
	Repos          int            `json:"repos"`
	Workflows      int            `json:"workflows"`
	Jobs           int            `json:"jobs"`
	ExecJobs       int            `json:"jobsRunningDependencyCode"`
	PublishJobs    int            `json:"publishingJobs"`
	ExposedPkgs    int            `json:"packagesReachable"`
	ExposedCreds   int            `json:"credentialsReachable"`
	MaxHops        int            `json:"maxHops"`
	TheftPaths     int            `json:"credentialTheftPaths"` // edges where dependency code obtains a credential
	PoisonPaths    int            `json:"artifactPoisonPaths"`  // build output / cache / runner tampering edges
	BySeverity     map[string]int `json:"bySeverity"`
	ReadinessScore int            `json:"wormReadinessScore"` // 0 (wide open) .. 100 (no paths)
}

// Build computes the full result.
func Build(repos []*model.Repo, warnings []string) *Result {
	jobs := analyze.Analyze(repos)
	g := analyze.BuildGraph(jobs)
	findings := analyze.Findings(repos, jobs, g)
	r := &Result{Version: Version, Findings: findings, Chains: g.Chains(), EntryPoints: g.EntryPoints(),
		Graph: g, Repos: repos, Warnings: warnings, Jobs: jobs}
	s := Summary{Repos: len(repos), Jobs: len(jobs), BySeverity: map[string]int{}}
	for _, rp := range repos {
		s.Workflows += len(rp.Workflows)
	}
	for _, j := range jobs {
		if j.HasActiveExec() {
			s.ExecJobs++
		}
		if len(j.Publishes) > 0 {
			s.PublishJobs++
		}
	}
	pk, cr := g.BlastRadius("external")
	s.ExposedPkgs, s.ExposedCreds = len(pk), len(cr)
	for _, c := range r.Chains {
		if c.Hops > s.MaxHops {
			s.MaxHops = c.Hops
		}
	}
	for _, f := range findings {
		s.BySeverity[f.Severity]++
	}
	for _, e := range g.Edges {
		switch e.Kind {
		case analyze.EdgePublishCred, analyze.EdgeReadsSecret, analyze.EdgeTokenWrite:
			s.TheftPaths++
		case analyze.EdgeArtifactPoison, analyze.EdgeCachePoison, analyze.EdgeRunnerPersist:
			s.PoisonPaths++
		}
	}
	// Simple, explainable score: start at 100, subtract per finding severity, floor at 0.
	score := 100 - 25*s.BySeverity["critical"] - 10*s.BySeverity["high"] - 4*s.BySeverity["medium"] - 1*s.BySeverity["low"]
	if score < 0 {
		score = 0
	}
	s.ReadinessScore = score
	r.Summary = s
	return r
}
