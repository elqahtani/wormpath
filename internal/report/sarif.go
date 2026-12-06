package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/elqahtani/wormpath/internal/analyze"
)

var secSeverity = map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
var sarifLevel = map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note"}

// JSON writes the machine-readable result.
func JSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// SARIF writes a SARIF 2.1.0 log suitable for GitHub code scanning.
// When multiple repos are scanned, artifact URIs are prefixed with the repo name.
func SARIF(w io.Writer, r *Result) error {
	var rules []map[string]any
	for _, ru := range analyze.Rules {
		rules = append(rules, map[string]any{
			"id":               ru.ID,
			"name":             ru.ID,
			"shortDescription": map[string]string{"text": ru.Title},
			"fullDescription":  map[string]string{"text": ru.Help},
			"help":             map[string]string{"text": ru.Help + "\n\nFix: " + ru.Fix, "markdown": "**" + ru.Title + "**\n\n" + ru.Help + "\n\n**Fix:** " + ru.Fix},
			"properties":       map[string]any{"tags": []string{"security", "supply-chain", "ci-cd"}},
		})
	}
	multi := len(r.Repos) > 1
	var results []map[string]any
	for _, f := range r.Findings {
		uri := f.File
		if multi {
			uri = f.Repo + "/" + f.File
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		msg := f.Message
		for _, e := range f.Evidence {
			msg += "\n- " + e
		}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   sarifLevel[f.Severity],
			"message": map[string]string{"text": msg},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": uri},
				"region":           map[string]int{"startLine": line},
			}}},
			"partialFingerprints": map[string]string{"wormpath/v1": fmt.Sprintf("%s:%s:%s:%s", f.RuleID, f.Repo, f.File, f.Job)},
			"properties":          map[string]string{"security-severity": secSeverity[f.Severity], "severity": f.Severity},
		})
	}
	// GitHub requires a rule-level security-severity for the severity column; use the max seen per rule.
	maxSev := map[string]string{}
	for _, f := range r.Findings {
		if cur, ok := maxSev[f.RuleID]; !ok || analyze.SevRank(f.Severity) < analyze.SevRank(cur) {
			maxSev[f.RuleID] = f.Severity
		}
	}
	for _, ru := range rules {
		sev := maxSev[ru["id"].(string)]
		if sev == "" {
			sev = "medium"
		}
		ru["properties"].(map[string]any)["security-severity"] = secSeverity[sev]
	}
	if results == nil {
		results = []map[string]any{}
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "WormPath", "version": r.Version, "informationUri": "https://github.com/elqahtani/wormpath", "rules": rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
