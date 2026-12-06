// Package manifest loads a repository from disk: dependency manifests, workflows and
// repo-level install-script mitigations.
package manifest

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/elqahtani/wormpath/internal/ghactions"
	"github.com/elqahtani/wormpath/internal/model"
)

var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, ".venv": true, "venv": true,
	"dist": true, "build": true, "__pycache__": true, ".tox": true,
}

// LoadRepo walks root and returns the repository model plus non-fatal parse warnings.
func LoadRepo(name, root string) (*model.Repo, []string) {
	r := &model.Repo{Name: name, Path: root}
	var warns []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		base := d.Name()
		switch {
		case base == "package.json":
			if m, err := parsePackageJSON(p, rel); err == nil {
				r.Manifests = append(r.Manifests, *m)
			} else {
				warns = append(warns, rel+": "+err.Error())
			}
		case base == "pyproject.toml":
			if m, err := parsePyproject(p, rel); err == nil {
				r.Manifests = append(r.Manifests, *m)
			} else {
				warns = append(warns, rel+": "+err.Error())
			}
		case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
			if m, err := parseRequirements(p, rel); err == nil {
				r.Manifests = append(r.Manifests, *m)
			}
		case base == ".npmrc" && !strings.Contains(rel, "/"):
			b, _ := os.ReadFile(p)
			if regexp.MustCompile(`(?m)^\s*ignore-scripts\s*=\s*true`).Match(b) {
				r.NpmIgnoreScripts = true
			}
		case base == ".yarnrc.yml" && !strings.Contains(rel, "/"):
			b, _ := os.ReadFile(p)
			if regexp.MustCompile(`(?m)^\s*enableScripts:\s*false`).Match(b) {
				r.YarnScriptsOff = true
			}
		case base == "renovate.json" || base == "renovate.json5" || base == ".renovaterc" || base == ".renovaterc.json":
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), "minimumReleaseAge") || strings.Contains(string(b), "stabilityDays") {
				r.RenovateCooldown = true
			}
		case rel == ".github/dependabot.yml" || rel == ".github/dependabot.yaml":
			r.DependabotPresent = true
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), "cooldown") {
				r.RenovateCooldown = true
			}
		case strings.HasPrefix(rel, ".github/workflows/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
			wf, err := ghactions.ParseFile(name, p, rel)
			if err != nil {
				warns = append(warns, err.Error())
			} else {
				r.Workflows = append(r.Workflows, wf)
			}
		}
		return nil
	})
	sort.Slice(r.Manifests, func(i, j int) bool { return r.Manifests[i].Path < r.Manifests[j].Path })
	return r, warns
}

type packageJSON struct {
	Name                 string            `json:"name"`
	Private              bool              `json:"private"`
	PackageManager       string            `json:"packageManager"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Scripts              map[string]string `json:"scripts"`
}

func parsePackageJSON(p, rel string) (*model.Manifest, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var pj packageJSON
	if err := json.Unmarshal(b, &pj); err != nil {
		return nil, err
	}
	m := &model.Manifest{Path: rel, Ecosystem: model.NPM, PackageManager: pj.PackageManager, Scripts: pj.Scripts}
	if pj.Name != "" && !pj.Private {
		m.Defines = &model.PackageRef{Ecosystem: model.NPM, Name: pj.Name}
	}
	seen := map[string]bool{}
	for _, deps := range []map[string]string{pj.Dependencies, pj.DevDependencies, pj.OptionalDependencies, pj.PeerDependencies} {
		for n := range deps {
			if !seen[n] {
				seen[n] = true
				m.Deps = append(m.Deps, model.PackageRef{Ecosystem: model.NPM, Name: n})
			}
		}
	}
	sortRefs(m.Deps)
	return m, nil
}

type pyproject struct {
	Project struct {
		Name                 string              `toml:"name"`
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
	} `toml:"project"`
	DependencyGroups map[string][]any `toml:"dependency-groups"`
	Tool             struct {
		Poetry struct {
			Name         string         `toml:"name"`
			Dependencies map[string]any `toml:"dependencies"`
			Group        map[string]struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"group"`
		} `toml:"poetry"`
	} `toml:"tool"`
}

func parsePyproject(p, rel string) (*model.Manifest, error) {
	var pp pyproject
	if _, err := toml.DecodeFile(p, &pp); err != nil {
		return nil, err
	}
	m := &model.Manifest{Path: rel, Ecosystem: model.PyPI}
	name := pp.Project.Name
	if name == "" {
		name = pp.Tool.Poetry.Name
	}
	if name != "" {
		m.Defines = &model.PackageRef{Ecosystem: model.PyPI, Name: NormalizePyPI(name)}
	}
	seen := map[string]bool{}
	add := func(spec string) {
		if n := reqName(spec); n != "" && !seen[n] {
			seen[n] = true
			m.Deps = append(m.Deps, model.PackageRef{Ecosystem: model.PyPI, Name: n})
		}
	}
	for _, d := range pp.Project.Dependencies {
		add(d)
	}
	for _, ds := range pp.Project.OptionalDependencies {
		for _, d := range ds {
			add(d)
		}
	}
	for _, ds := range pp.DependencyGroups {
		for _, d := range ds {
			if s, ok := d.(string); ok {
				add(s)
			}
		}
	}
	for n := range pp.Tool.Poetry.Dependencies {
		if strings.ToLower(n) != "python" {
			add(n)
		}
	}
	for _, g := range pp.Tool.Poetry.Group {
		for n := range g.Dependencies {
			add(n)
		}
	}
	sortRefs(m.Deps)
	return m, nil
}

func parseRequirements(p, rel string) (*model.Manifest, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	m := &model.Manifest{Path: rel, Ecosystem: model.PyPI}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") || strings.Contains(line, "://") {
			continue
		}
		if n := reqName(line); n != "" && !seen[n] {
			seen[n] = true
			m.Deps = append(m.Deps, model.PackageRef{Ecosystem: model.PyPI, Name: n})
		}
	}
	sortRefs(m.Deps)
	return m, nil
}

var reqNameRe = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

func reqName(spec string) string {
	mm := reqNameRe.FindStringSubmatch(spec)
	if mm == nil {
		return ""
	}
	return NormalizePyPI(mm[1])
}

var pepNorm = regexp.MustCompile(`[-_.]+`)

// NormalizePyPI applies PEP 503 name normalisation.
func NormalizePyPI(n string) string { return pepNorm.ReplaceAllString(strings.ToLower(n), "-") }

func sortRefs(r []model.PackageRef) {
	sort.Slice(r, func(i, j int) bool { return r[i].Name < r[j].Name })
}
