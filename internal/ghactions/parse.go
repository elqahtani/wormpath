// Package ghactions parses GitHub Actions workflow files, keeping line numbers for reporting.
package ghactions

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/elqahtani/wormpath/internal/model"
	"gopkg.in/yaml.v3"
)

// ParseFile reads and parses a workflow file.
func ParseFile(repo, absPath, relPath string) (*model.Workflow, error) {
	b, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}
	return Parse(repo, relPath, b)
}

// Parse parses workflow YAML bytes.
func Parse(repo, relPath string, data []byte) (*model.Workflow, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", relPath, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: not a workflow mapping", relPath)
	}
	root := doc.Content[0]
	wf := &model.Workflow{Repo: repo, File: relPath}
	forEach(root, func(k string, key, v *yaml.Node) {
		switch k {
		case "name":
			wf.Name = v.Value
		case "on", "true": // YAML 1.1 parses bare `on` as boolean true in some parsers
			wf.Triggers = triggers(v)
		case "permissions":
			wf.Permissions = permissions(v)
		case "env":
			wf.Env = stringMap(v)
		case "jobs":
			forEach(v, func(id string, jk, jv *yaml.Node) {
				wf.Jobs = append(wf.Jobs, job(id, jk, jv))
			})
		}
	})
	return wf, nil
}

func forEach(m *yaml.Node, fn func(k string, key, val *yaml.Node)) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		fn(m.Content[i].Value, m.Content[i], m.Content[i+1])
	}
}

func triggers(v *yaml.Node) []string {
	var out []string
	switch v.Kind {
	case yaml.ScalarNode:
		out = append(out, v.Value)
	case yaml.SequenceNode:
		for _, c := range v.Content {
			out = append(out, c.Value)
		}
	case yaml.MappingNode:
		forEach(v, func(k string, _, _ *yaml.Node) { out = append(out, k) })
	}
	return out
}

func permissions(v *yaml.Node) *model.Permissions {
	p := &model.Permissions{Scopes: map[string]string{}}
	switch v.Kind {
	case yaml.ScalarNode:
		p.All = v.Value
	case yaml.MappingNode:
		forEach(v, func(k string, _, val *yaml.Node) { p.Scopes[k] = val.Value })
	}
	return p
}

func stringMap(v *yaml.Node) map[string]string {
	out := map[string]string{}
	switch v.Kind {
	case yaml.MappingNode:
		forEach(v, func(k string, _, val *yaml.Node) { out[k] = scalarString(val) })
	case yaml.ScalarNode:
		// e.g. `env: ${{ fromJSON(...) }}`; keep the raw expression so secret refs are still visible.
		out["<expr>"] = v.Value
	}
	return out
}

func scalarString(v *yaml.Node) string {
	if v.Kind == yaml.ScalarNode {
		return v.Value
	}
	b, _ := yaml.Marshal(v)
	return strings.TrimSpace(string(b))
}

func job(id string, key, v *yaml.Node) *model.Job {
	j := &model.Job{ID: id, Line: key.Line}
	forEach(v, func(k string, _, val *yaml.Node) {
		switch k {
		case "name":
			j.Name = val.Value
		case "runs-on":
			j.RunsOn = runsOn(val)
		case "permissions":
			j.Permissions = permissions(val)
		case "env":
			j.Env = stringMap(val)
		case "needs":
			j.Needs = triggers(val)
		case "uses":
			j.UsesWorkflow = val.Value
		case "secrets":
			if val.Kind == yaml.ScalarNode && val.Value == "inherit" {
				j.SecretsInherit = true
			} else {
				// explicit secrets passed to a reusable workflow: keep as env-like refs
				if j.Env == nil {
					j.Env = map[string]string{}
				}
				for kk, vv := range stringMap(val) {
					j.Env["secrets."+kk] = vv
				}
			}
		case "defaults":
			forEach(val, func(dk string, _, dv *yaml.Node) {
				if dk == "run" {
					forEach(dv, func(rk string, _, rv *yaml.Node) {
						if rk == "working-directory" {
							j.WorkingDir = rv.Value
						}
					})
				}
			})
		case "steps":
			if val.Kind == yaml.SequenceNode {
				for i, s := range val.Content {
					j.Steps = append(j.Steps, step(i, s))
				}
			}
		}
	})
	for _, l := range j.RunsOn {
		ll := strings.ToLower(l)
		if ll == "self-hosted" || (!strings.HasPrefix(ll, "ubuntu-") && !strings.HasPrefix(ll, "windows-") &&
			!strings.HasPrefix(ll, "macos-") && !strings.Contains(ll, "${{")) {
			j.SelfHosted = true
		}
	}
	return j
}

func runsOn(v *yaml.Node) []string {
	switch v.Kind {
	case yaml.ScalarNode:
		return []string{v.Value}
	case yaml.SequenceNode:
		var out []string
		for _, c := range v.Content {
			out = append(out, c.Value)
		}
		return out
	case yaml.MappingNode:
		var out []string
		forEach(v, func(k string, _, val *yaml.Node) {
			switch k {
			case "group":
				out = append(out, "group:"+val.Value)
			case "labels":
				out = append(out, runsOn(val)...)
			}
		})
		return out
	}
	return nil
}

func step(i int, v *yaml.Node) *model.Step {
	s := &model.Step{Index: i, Line: v.Line}
	forEach(v, func(k string, _, val *yaml.Node) {
		switch k {
		case "name":
			s.Name = val.Value
		case "uses":
			s.Uses = val.Value
		case "run":
			s.Run = val.Value
			s.RunLine = val.Line
		case "with":
			s.With = stringMap(val)
		case "env":
			s.Env = stringMap(val)
		case "working-directory":
			s.WorkingDir = val.Value
		}
	})
	return s
}

// SortedKeys is a small helper used by reporters.
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
