// Package fix applies conservative, text-preserving hardening edits to workflow files.
//
// Only edits that cannot change what gets built or published are automated:
//   - actions/checkout: persist-credentials: false (in jobs that run dependency code)
//   - npm ci / npm install: --ignore-scripts (only in jobs that also publish)
//   - workflow-level `permissions: contents: read` when no permissions are declared anywhere
//
// Splitting install and publish into separate jobs needs a human and is reported, not automated.
package fix

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/elqahtani/wormpath/internal/analyze"
	"github.com/elqahtani/wormpath/internal/model"
)

// Change is one proposed or applied edit.
type Change struct {
	Repo        string
	File        string
	Line        int
	Description string
}

type edit struct {
	line    int // 0-based line index
	replace bool
	text    []string
	desc    string
}

var npmInstallRe = regexp.MustCompile(`\bnpm\s+(ci|install|i)\b`)

// Run computes (and optionally writes) fixes for all repos.
func Run(repos []*model.Repo, write bool) ([]Change, error) {
	jobs := analyze.Analyze(repos)
	byFile := map[string][]*analyze.JobAnalysis{}
	for _, ja := range jobs {
		k := ja.Repo.Path + "\x00" + ja.Workflow.File
		byFile[k] = append(byFile[k], ja)
	}
	var changes []Change
	keys := make([]string, 0, len(byFile))
	for k := range byFile {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		jas := byFile[k]
		repo, wf := jas[0].Repo, jas[0].Workflow
		p := filepath.Join(repo.Path, filepath.FromSlash(wf.File))
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		lines := strings.Split(string(b), "\n")
		var edits []edit

		anyPerms := wf.Permissions != nil
		anyActive := false
		for _, ja := range jas {
			if ja.Job.Permissions != nil {
				anyPerms = true
			}
			if !ja.HasActiveExec() {
				continue
			}
			anyActive = true
			publishes := len(ja.Publishes) > 0
			for _, s := range ja.Job.Steps {
				u := strings.ToLower(strings.SplitN(s.Uses, "@", 2)[0])
				if u == "actions/checkout" && !strings.EqualFold(strings.TrimSpace(s.With["persist-credentials"]), "false") {
					if e, ok := checkoutEdit(lines, s); ok {
						edits = append(edits, e)
					}
				}
				if publishes && s.Run != "" && s.RunLine > 0 {
					edits = append(edits, npmEdits(lines, s)...)
				}
			}
		}
		if anyActive && !anyPerms {
			for i, l := range lines {
				if strings.HasPrefix(l, "jobs:") {
					edits = append(edits, edit{line: i, text: []string{"permissions:", "  contents: read", ""},
						desc: "declare least-privilege GITHUB_TOKEN permissions (add per-job scopes where needed)"})
					break
				}
			}
		}
		if len(edits) == 0 {
			continue
		}
		sort.SliceStable(edits, func(i, j int) bool { return edits[i].line > edits[j].line })
		for _, e := range edits {
			changes = append(changes, Change{Repo: repo.Name, File: wf.File, Line: e.line + 1, Description: e.desc})
			if e.replace {
				lines[e.line] = e.text[0]
			} else {
				lines = append(lines[:e.line], append(e.text, lines[e.line:]...)...)
			}
		}
		if write {
			if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
				return nil, err
			}
		}
	}
	sort.SliceStable(changes, func(i, j int) bool {
		if changes[i].Repo+changes[i].File != changes[j].Repo+changes[j].File {
			return changes[i].Repo+changes[i].File < changes[j].Repo+changes[j].File
		}
		return changes[i].Line < changes[j].Line
	})
	return changes, nil
}

func leadingSpaces(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }

// checkoutEdit inserts persist-credentials: false into an actions/checkout step.
func checkoutEdit(lines []string, s *model.Step) (edit, bool) {
	start := s.Line - 1
	if start < 0 || start >= len(lines) {
		return edit{}, false
	}
	// key indent: column of the first key of the step mapping (after "- ")
	first := lines[start]
	keyIndent := leadingSpaces(first)
	if strings.HasPrefix(strings.TrimLeft(first, " "), "- ") {
		keyIndent += 2
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if leadingSpaces(lines[i]) < keyIndent {
			end = i
			break
		}
	}
	for i := start; i < end; i++ {
		l := lines[i]
		ind := leadingSpaces(l)
		t := strings.TrimLeft(l, " -")
		if (ind == keyIndent || (i == start)) && strings.HasPrefix(t, "with:") {
			child := keyIndent + 2
			if i+1 < end && strings.TrimSpace(lines[i+1]) != "" {
				child = leadingSpaces(lines[i+1])
			}
			return edit{line: i + 1, text: []string{strings.Repeat(" ", child) + "persist-credentials: false"},
				desc: "actions/checkout: persist-credentials: false (token no longer written to .git/config)"}, true
		}
	}
	for i := start; i < end; i++ {
		if strings.Contains(lines[i], "uses:") && strings.Contains(lines[i], "actions/checkout") {
			pad := strings.Repeat(" ", keyIndent)
			return edit{line: i + 1, text: []string{pad + "with:", pad + "  persist-credentials: false"},
				desc: "actions/checkout: persist-credentials: false (token no longer written to .git/config)"}, true
		}
	}
	return edit{}, false
}

// npmEdits adds --ignore-scripts to npm installs in run blocks of publishing jobs.
func npmEdits(lines []string, s *model.Step) []edit {
	var out []edit
	runLines := strings.Count(strings.TrimRight(s.Run, "\n"), "\n") + 1
	from := s.RunLine - 1
	if from < 0 || from >= len(lines) {
		return nil
	}
	to := from + 1 // single-line `run: npm ci`
	if idx := strings.Index(lines[from], "run:"); idx >= 0 {
		rest := strings.TrimSpace(lines[from][idx+4:])
		if strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, ">") {
			from, to = from+1, from+1+runLines // block scalar: content starts on the next line
		}
	}
	for i := from; i < len(lines) && i < to; i++ {
		l := lines[i]
		if strings.Contains(l, "--ignore-scripts") {
			continue
		}
		loc := npmInstallRe.FindStringIndex(l)
		if loc == nil {
			continue
		}
		nl := l[:loc[1]] + " --ignore-scripts" + l[loc[1]:]
		out = append(out, edit{line: i, replace: true, text: []string{nl},
			desc: "npm install: --ignore-scripts in a publishing job (allow-list required native builds with `npm rebuild <pkg>`)"})
	}
	return out
}
