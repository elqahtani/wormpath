package guard

import (
	"fmt"
	"io"
	"strings"
)

// Report is the JSON shape of `wormpath guard check`.
type Report struct {
	Host      string      `json:"host"`
	Platform  string      `json:"platform"`
	Kernel    string      `json:"kernel,omitempty"`
	Scripts   []ScriptRun `json:"scripts,omitempty"`
	Findings  []Finding   `json:"findings"`
	Warnings  []string    `json:"warnings,omitempty"`
	Baseline  string      `json:"baselineTaken,omitempty"`
	CheckedAt string      `json:"checkedAt"`
}

// WriteText renders a human-readable report.
func WriteText(w io.Writer, r *Report, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\033[" + code + "m" + s + "\033[0m"
	}
	sev := map[string]string{"critical": "1;31", "high": "31", "medium": "33", "low": "2", "info": "2"}
	fmt.Fprintf(w, "%s  host %s (%s %s)\n", c("1", "WormPath guard"), r.Host, r.Platform, r.Kernel)
	if len(r.Scripts) > 0 {
		pk := map[string]bool{}
		for _, s := range r.Scripts {
			pk[s.Package] = true
		}
		fmt.Fprintf(w, "%s\n", c("2", fmt.Sprintf("%d lifecycle script(s) from %d package(s) ran through the guard", len(r.Scripts), len(pk))))
	}
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	fmt.Fprintf(w, "\n%s\n", c("1", fmt.Sprintf("== Findings (%d critical, %d high, %d medium, %d low) ==",
		counts["critical"], counts["high"], counts["medium"], counts["low"])))
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, c("32", "  Nothing suspicious changed since the baseline."))
	}
	for _, f := range r.Findings {
		if f.Severity == "info" {
			continue
		}
		fmt.Fprintf(w, "\n  %s %s %s\n", c(sev[f.Severity], fmt.Sprintf("%-8s", strings.ToUpper(f.Severity))), c("36", f.Rule), f.Title)
		if f.Package != "" {
			fmt.Fprintf(w, "           %s %s\n", c("35", "package:"), f.Package)
		}
		fmt.Fprintf(w, "           %s\n", f.Detail)
		for _, e := range f.Evidence {
			fmt.Fprintf(w, "           %s\n", c("2", "• "+e))
		}
	}
	for _, wn := range r.Warnings {
		fmt.Fprintln(w, c("33", "warning: "+wn))
	}
}

// WriteScriptsSummary prints what each lifecycle script did (used after `guard npm`).
func WriteScriptsSummary(w io.Writer, runs []ScriptRun) {
	if len(runs) == 0 {
		fmt.Fprintln(w, "wormpath guard: no lifecycle scripts ran")
		return
	}
	fmt.Fprintf(w, "\nwormpath guard: %d lifecycle script(s)\n", len(runs))
	for _, s := range runs {
		var notes []string
		if len(s.SecretsSeen) > 0 {
			if s.Scrubbed {
				notes = append(notes, fmt.Sprintf("%d secret(s) scrubbed", len(s.SecretsSeen)))
			} else {
				notes = append(notes, "SECRETS VISIBLE: "+strings.Join(s.SecretsSeen, ","))
			}
		}
		if len(s.Survivors) > 0 {
			n := fmt.Sprintf("%d process(es) outlived the script", len(s.Survivors))
			if s.Killed {
				n += " (killed)"
			}
			notes = append(notes, n)
		}
		for _, fc := range s.FileChanges {
			notes = append(notes, fc.Change+" "+fc.Path)
		}
		for _, a := range s.Attempts {
			notes = append(notes, "BLOCKED: "+a.Detail+a.Times())
		}
		if s.ExitCode != 0 {
			notes = append(notes, fmt.Sprintf("exit %d", s.ExitCode))
		}
		mark := "  ok "
		if len(s.Survivors) > 0 || len(s.FileChanges) > 0 || len(s.Attempts) > 0 {
			mark = "  !! "
		}
		fmt.Fprintf(w, "%s%-45s %s\n", mark, s.Label(), strings.Join(notes, "; "))
	}
}
