package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/elqahtani/wormpath/internal/analyze"
)

type palette struct{ reset, bold, dim, red, yellow, cyan, magenta, green, blue string }

func colors(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\033[0m", "\033[1m", "\033[2m", "\033[31m", "\033[33m", "\033[36m", "\033[35m", "\033[32m", "\033[34m"}
}

// Text writes a human-readable report.
func Text(w io.Writer, r *Result, color bool, verbose bool) {
	c := colors(color)
	sevColor := map[string]string{"critical": c.red + c.bold, "high": c.red, "medium": c.yellow, "low": c.dim}
	s := r.Summary

	fmt.Fprintf(w, "%sWormPath %s%s  supply-chain worm propagation analysis\n", c.bold, r.Version, c.reset)
	fmt.Fprintf(w, "%sScanned %d repos, %d workflows, %d jobs: %d run third-party dependency code, %d publish.%s\n\n",
		c.dim, s.Repos, s.Workflows, s.Jobs, s.ExecJobs, s.PublishJobs, c.reset)

	scoreColor := c.green
	if s.ReadinessScore < 50 {
		scoreColor = c.red
	} else if s.ReadinessScore < 80 {
		scoreColor = c.yellow
	}
	fmt.Fprintf(w, "%sWorm readiness score:%s %s%s%d/100%s   ", c.bold, c.reset, scoreColor, c.bold, s.ReadinessScore, c.reset)
	fmt.Fprintf(w, "packages a worm can re-publish: %s%d%s   credentials reachable: %s%d%s   max hops: %s%d%s\n",
		c.bold, s.ExposedPkgs, c.reset, c.bold, s.ExposedCreds, c.reset, c.bold, s.MaxHops, c.reset)
	fmt.Fprintf(w, "%scredential-theft paths: %d   build/cache/runner poisoning paths: %d%s\n\n", c.dim, s.TheftPaths, s.PoisonPaths, c.reset)

	if len(r.Chains) > 0 {
		fmt.Fprintf(w, "%s== Propagation paths (patient zero: any compromised dependency) ==%s\n", c.bold, c.reset)
		// Group chains that only differ in their final sink, so one path prints once.
		type group struct {
			ch    analyze.Chain
			sinks []int // indexes into r.Chains
		}
		var groups []*group
		byKey := map[string]*group{}
		for i, ch := range r.Chains {
			var ids []string
			for _, n := range ch.Nodes[:len(ch.Nodes)-1] {
				ids = append(ids, n.ID)
			}
			key := strings.Join(ids, ">")
			if g, ok := byKey[key]; ok {
				g.sinks = append(g.sinks, i)
				continue
			}
			g := &group{ch: ch, sinks: []int{i}}
			byKey[key] = g
			groups = append(groups, g)
		}
		limit := 6
		if verbose {
			limit = len(groups)
		}
		for gi, gr := range groups {
			if gi >= limit {
				fmt.Fprintf(w, "\n  %s... %d more path(s) (use --verbose or --format html)%s\n", c.dim, len(groups)-limit, c.reset)
				break
			}
			ch := gr.ch
			fmt.Fprintf(w, "\n  %s[%d hop%s]%s\n", c.magenta+c.bold, ch.Hops, plural(ch.Hops), c.reset)
			last := len(ch.Nodes) - 1
			for k, n := range ch.Nodes[:last] {
				if k > 0 {
					e := ch.Edges[k-1]
					fmt.Fprintf(w, "  %s%s└─ %s%s %s(%s)%s\n", indent(k-1), c.dim, e.Kind, c.reset, c.dim, truncate(e.Detail, 80), c.reset)
				}
				fmt.Fprintf(w, "  %s%s\n", indent(k), nodeLabel(n, c))
			}
			for _, si := range gr.sinks {
				sc := r.Chains[si]
				e := sc.Edges[len(sc.Edges)-1]
				fmt.Fprintf(w, "  %s%s└─ %s%s %s(%s)%s\n", indent(last-1), c.dim, e.Kind, c.reset, c.dim, truncate(e.Detail, 80), c.reset)
				fmt.Fprintf(w, "  %s%s\n", indent(last), nodeLabel(sc.Nodes[len(sc.Nodes)-1], c))
			}
		}
		fmt.Fprintln(w)
	}

	if len(r.EntryPoints) > 0 {
		fmt.Fprintf(w, "%s== Entry points ranked by blast radius ==%s\n", c.bold, c.reset)
		for _, ep := range r.EntryPoints {
			fmt.Fprintf(w, "  %-55s %s%d pkg%s%s, %d credential%s\n", ep.Job.Label, c.bold, len(ep.Pkgs), plural(len(ep.Pkgs)), c.reset, len(ep.Creds), plural(len(ep.Creds)))
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "%s== Findings (%d critical, %d high, %d medium, %d low) ==%s\n", c.bold,
		s.BySeverity["critical"], s.BySeverity["high"], s.BySeverity["medium"], s.BySeverity["low"], c.reset)
	if len(r.Findings) == 0 {
		fmt.Fprintf(w, "  %sNo propagation paths found.%s\n", c.green, c.reset)
	}
	for _, f := range r.Findings {
		if !verbose && f.Severity == "low" {
			continue
		}
		loc := f.Repo + "/" + f.File
		if f.Line > 0 {
			loc += fmt.Sprintf(":%d", f.Line)
		}
		fmt.Fprintf(w, "\n  %s%-8s%s %s%s%s %s\n", sevColor[f.Severity], strings.ToUpper(f.Severity), c.reset, c.cyan, f.RuleID, c.reset, f.Title)
		fmt.Fprintf(w, "           %s%s%s\n", c.dim, loc, c.reset)
		fmt.Fprintf(w, "           %s\n", f.Message)
		for _, e := range f.Evidence {
			fmt.Fprintf(w, "           %s• %s%s\n", c.dim, e, c.reset)
		}
		if verbose {
			fmt.Fprintf(w, "           %sfix:%s %s\n", c.green, c.reset, analyze.RuleByID(f.RuleID).Fix)
		}
	}
	if !verbose && s.BySeverity["low"] > 0 {
		fmt.Fprintf(w, "\n  %s%d low-severity finding(s) hidden; use --verbose to show them and fix guidance.%s\n", c.dim, s.BySeverity["low"], c.reset)
	}
	for _, wn := range r.Warnings {
		fmt.Fprintf(w, "%swarning: %s%s\n", c.yellow, wn, c.reset)
	}
}

func nodeLabel(n *analyze.Node, c palette) string {
	switch n.Kind {
	case analyze.NodeExternal:
		return c.red + "☣ " + n.Label + c.reset
	case analyze.NodeJob:
		return c.blue + "⚙ " + n.Label + c.reset
	case analyze.NodePackage:
		return c.magenta + c.bold + "📦 " + n.Sub + ":" + n.Label + c.reset
	case analyze.NodeCred:
		return c.yellow + "🔑 " + n.Label + c.reset + c.dim + " [" + n.Sub + "]" + c.reset
	}
	return n.Label
}

func indent(k int) string { return strings.Repeat("  ", k) }

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
