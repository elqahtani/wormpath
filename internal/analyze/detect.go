package analyze

import (
	"path"
	"regexp"
	"strings"

	"github.com/elqahtani/wormpath/internal/model"
)

// ExecKind describes how third-party dependency code gets to run in a step.
type ExecKind string

const (
	// ExecInstallHook: a package manager runs dependency lifecycle scripts
	// (preinstall/install/postinstall, setup.py builds). This is how Shai-Hulud executed.
	ExecInstallHook ExecKind = "install-hook"
	// ExecRun: dependency code runs because the step imports/executes installed packages
	// (npm run build, pytest, npx ...). --ignore-scripts does not stop this.
	ExecRun ExecKind = "dependency-run"
)

// Exec is a point in a job where code from dependencies can execute.
type Exec struct {
	Step      *model.Step
	Kind      ExecKind
	Ecosystem model.Ecosystem
	Tool      string // npm, yarn, pnpm, pip, uv, poetry, npx, ...
	Dir       string // directory the command runs in (relative to repo root, "" = root)
	ReqFiles  []string
	Command   string
	Mitigated string // non-empty when lifecycle scripts are disabled (why)
	Note      string
}

// Publish is a step that publishes something consumers will install.
type Publish struct {
	Step      *model.Step
	Ecosystem model.Ecosystem
	Tool      string
	Dir       string
	Command   string
	UsesOIDC  bool
}

var (
	cdRe        = regexp.MustCompile(`^cd\s+["']?([^"'&;|]+?)["']?$`)
	splitCmdRe  = regexp.MustCompile(`\s*(?:&&|\|\||;|\|)\s*`)
	envAssignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=\S*$`)
)

// commands splits a run script into simple commands, tracking `cd` for directory context.
type cmd struct {
	words []string
	raw   string
	dir   string
	env   map[string]string
}

func splitCommands(run, baseDir string) []cmd {
	var out []cmd
	dir := baseDir
	// join line continuations
	run = strings.ReplaceAll(run, "\\\n", " ")
	for _, line := range strings.Split(run, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, part := range splitCmdRe.Split(line, -1) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if m := cdRe.FindStringSubmatch(part); m != nil {
				dir = joinDir(dir, strings.TrimSpace(m[1]))
				continue
			}
			words := strings.Fields(part)
			env := map[string]string{}
			for len(words) > 0 && envAssignRe.MatchString(words[0]) {
				kv := strings.SplitN(words[0], "=", 2)
				env[kv[0]] = kv[1]
				words = words[1:]
			}
			// strip common wrappers
			for len(words) > 0 && (words[0] == "sudo" || words[0] == "time" || words[0] == "exec" || words[0] == "env") {
				words = words[1:]
			}
			if len(words) == 0 {
				continue
			}
			out = append(out, cmd{words: words, raw: part, dir: dir, env: env})
		}
	}
	return out
}

func joinDir(base, d string) string {
	d = strings.Trim(d, "'\"")
	d = strings.TrimPrefix(d, "${{ github.workspace }}/")
	d = strings.TrimPrefix(d, "$GITHUB_WORKSPACE/")
	if strings.HasPrefix(d, "/") || strings.Contains(d, "$") {
		return base
	}
	p := path.Clean(path.Join(base, d))
	if p == "." {
		return ""
	}
	return p
}

func has(words []string, flags ...string) bool {
	for _, w := range words {
		for _, f := range flags {
			if w == f || strings.HasPrefix(w, f+"=") {
				return true
			}
		}
	}
	return false
}

// pythonModule turns `python -m pip install x` into `pip install x`.
func normalizePython(words []string) []string {
	// `wormpath guard npm [flags] -- <npm args>` still runs install scripts (guarded): treat as npm.
	if len(words) >= 3 && strings.HasSuffix(strings.Trim(words[0], `"'`), "wormpath") && words[1] == "guard" && words[2] == "npm" {
		for i := 3; i < len(words); i++ {
			if words[i] == "--" && i+1 < len(words) {
				return append([]string{"npm"}, words[i+1:]...)
			}
		}
	}
	if len(words) >= 3 && (strings.HasPrefix(words[0], "python") || words[0] == "py") && words[1] == "-m" {
		return words[2:]
	}
	return words
}

// DetectExecs finds dependency-code execution points in a step.
// envTrue reports whether an env var is set truthy for this step (job/workflow/step env).
func DetectExecs(s *model.Step, baseDir string, repo *model.Repo, envTrue func(string) bool) []Exec {
	var out []Exec
	stepDir := baseDir
	if s.WorkingDir != "" {
		stepDir = joinDir(baseDir, s.WorkingDir)
	}
	if s.Uses != "" {
		u := strings.ToLower(strings.SplitN(s.Uses, "@", 2)[0])
		switch {
		case u == "bahmutov/npm-install" || u == "borales/actions-yarn":
			out = append(out, Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.NPM, Tool: u, Dir: joinDir(stepDir, s.With["working-directory"]), Command: s.Uses})
		case u == "pnpm/action-setup":
			if ri := s.With["run_install"]; ri != "" && ri != "false" {
				out = append(out, pnpmExec(s, stepDir, repo, s.Uses, s.With["version"]))
			}
		case u == "py-actions/py-dependency-install":
			out = append(out, Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.PyPI, Tool: u, Dir: stepDir, Command: s.Uses})
		case strings.HasPrefix(u, "cypress-io/github-action"):
			out = append(out, Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.NPM, Tool: u, Dir: stepDir, Command: s.Uses})
		case u == "changesets/action" || u == "cycjimmy/semantic-release-action":
			out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: u, Dir: stepDir, Command: s.Uses})
		}
		return out
	}
	if s.Run == "" {
		return nil
	}
	for _, c := range splitCommands(s.Run, stepDir) {
		w := normalizePython(c.words)
		tool := w[0]
		sub := ""
		if len(w) > 1 {
			sub = w[1]
		}
		inlineTrue := func(k string) bool {
			v := strings.ToLower(c.env[k])
			return v == "true" || v == "1" || envTrue(k)
		}
		switch tool {
		case "npm":
			switch sub {
			case "ci", "install", "i", "add", "install-test", "it", "install-ci-test", "rebuild", "update", "up":
				e := Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.NPM, Tool: "npm", Dir: c.dir, Command: c.raw}
				switch {
				case has(w, "--ignore-scripts"):
					e.Mitigated = "--ignore-scripts"
				case inlineTrue("npm_config_ignore_scripts") || inlineTrue("NPM_CONFIG_IGNORE_SCRIPTS"):
					e.Mitigated = "npm_config_ignore_scripts env"
				case repo.NpmIgnoreScripts:
					e.Mitigated = ".npmrc ignore-scripts=true"
				}
				out = append(out, e)
			case "run", "run-script", "test", "t", "start", "exec", "x", "rb":
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: "npm", Dir: c.dir, Command: c.raw})
			}
		case "yarn":
			if sub == "" || sub == "install" || sub == "add" || strings.HasPrefix(sub, "--") {
				e := Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.NPM, Tool: "yarn", Dir: c.dir, Command: c.raw}
				switch {
				case has(w, "--ignore-scripts"):
					e.Mitigated = "--ignore-scripts"
				case repo.YarnScriptsOff:
					e.Mitigated = ".yarnrc.yml enableScripts: false"
				case strings.ToLower(c.env["YARN_ENABLE_SCRIPTS"]) == "false":
					e.Mitigated = "YARN_ENABLE_SCRIPTS=false"
				}
				out = append(out, e)
			} else if sub == "dlx" {
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: "yarn dlx", Dir: c.dir, Command: c.raw, Note: "downloads and runs a package"})
			} else if sub != "publish" && sub != "npm" && sub != "config" && sub != "set" && sub != "cache" {
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: "yarn", Dir: c.dir, Command: c.raw})
			}
		case "pnpm":
			switch sub {
			case "install", "i", "add", "update", "up", "rebuild":
				e := pnpmExec(s, c.dir, repo, c.raw, "")
				if has(w, "--ignore-scripts") {
					e.Mitigated = "--ignore-scripts"
				}
				out = append(out, e)
			case "dlx":
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: "pnpm dlx", Dir: c.dir, Command: c.raw, Note: "downloads and runs a package"})
			case "run", "test", "t", "exec", "start", "build", "lint":
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: "pnpm", Dir: c.dir, Command: c.raw})
			}
		case "bun":
			switch sub {
			case "install", "i", "add":
				out = append(out, Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.NPM, Tool: "bun", Dir: c.dir, Command: c.raw,
					Mitigated: "bun only runs lifecycle scripts of trustedDependencies", Note: "check trustedDependencies in package.json"})
			case "run", "test", "x":
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: "bun", Dir: c.dir, Command: c.raw})
			}
		case "npx", "bunx":
			out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: tool, Dir: c.dir, Command: c.raw, Note: "downloads and runs a package"})
		case "node":
			// inline scripts (node -e / heredoc) rarely load dependencies; script files usually do
			if !has(w, "-e", "--eval", "-p", "--print") && !strings.Contains(c.raw, "<<") {
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.NPM, Tool: "node", Dir: c.dir, Command: c.raw})
			}
		case "pip", "pip3":
			if sub == "install" {
				out = append(out, pipExec(s, c, w, "pip"))
			}
		case "uv":
			if sub == "sync" || sub == "add" || (sub == "pip" && len(w) > 2 && (w[2] == "install" || w[2] == "sync")) {
				out = append(out, pipExec(s, c, w, "uv"))
			} else if sub == "run" || sub == "tool" {
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.PyPI, Tool: "uv " + sub, Dir: c.dir, Command: c.raw})
			}
		case "uvx", "pipx":
			out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.PyPI, Tool: tool, Dir: c.dir, Command: c.raw, Note: "downloads and runs a package"})
		case "poetry", "pipenv", "pdm":
			if sub == "install" || sub == "sync" || sub == "add" || sub == "update" {
				out = append(out, pipExec(s, c, w, tool))
			} else if sub == "run" {
				out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.PyPI, Tool: tool + " run", Dir: c.dir, Command: c.raw})
			}
		case "build", "setup.py":
			out = append(out, Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.PyPI, Tool: "python -m build", Dir: c.dir, Command: c.raw, Note: "installs build backends and runs their hooks"})
		case "pytest", "tox", "nox", "python", "python3":
			out = append(out, Exec{Step: s, Kind: ExecRun, Ecosystem: model.PyPI, Tool: tool, Dir: c.dir, Command: c.raw, Note: "site-packages .pth files execute at interpreter start"})
		}
	}
	return out
}

func pnpmExec(s *model.Step, dir string, repo *model.Repo, command, actionVersion string) Exec {
	e := Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.NPM, Tool: "pnpm", Dir: dir, Command: command}
	ver := actionVersion
	for _, m := range repo.Manifests {
		if strings.HasPrefix(m.PackageManager, "pnpm@") {
			ver = strings.TrimPrefix(m.PackageManager, "pnpm@")
		}
	}
	if ver != "" && majorAtLeast(ver, 10) {
		e.Mitigated = "pnpm >= 10 blocks dependency lifecycle scripts unless allow-listed (onlyBuiltDependencies)"
	} else if ver == "" {
		e.Note = "pnpm version unknown; pnpm >= 10 blocks dependency lifecycle scripts by default"
	}
	return e
}

func majorAtLeast(v string, n int) bool {
	v = strings.TrimLeft(v, "^~v=")
	maj := 0
	for _, c := range v {
		if c < '0' || c > '9' {
			break
		}
		maj = maj*10 + int(c-'0')
	}
	return maj >= n
}

func pipExec(s *model.Step, c cmd, w []string, tool string) Exec {
	e := Exec{Step: s, Kind: ExecInstallHook, Ecosystem: model.PyPI, Tool: tool, Dir: c.dir, Command: c.raw}
	for i := 0; i < len(w); i++ {
		if (w[i] == "-r" || w[i] == "--requirement") && i+1 < len(w) {
			e.ReqFiles = append(e.ReqFiles, joinDir(c.dir, w[i+1]))
		} else if strings.HasPrefix(w[i], "--requirement=") {
			e.ReqFiles = append(e.ReqFiles, joinDir(c.dir, strings.TrimPrefix(w[i], "--requirement=")))
		}
	}
	if has(w, "--only-binary") && strings.Contains(c.raw, ":all:") {
		e.Note = "--only-binary :all: blocks sdist build hooks, but wheels can still ship auto-executing .pth files"
	} else {
		e.Note = "sdist builds run setup.py/build backends; wheels can ship auto-executing .pth files"
	}
	return e
}

// DetectPublishes finds steps that publish packages, images or releases. package.json scripts
// invoked by the step (npm/pnpm/yarn run X) are resolved so wrapper scripts are not missed.
func DetectPublishes(s *model.Step, baseDir string, oidc bool, repo *model.Repo) []Publish {
	stepDir := baseDir
	if s.WorkingDir != "" {
		stepDir = joinDir(baseDir, s.WorkingDir)
	}
	if s.Uses != "" {
		var out []Publish
		u := strings.ToLower(strings.SplitN(s.Uses, "@", 2)[0])
		switch {
		case u == "pypa/gh-action-pypi-publish":
			usesPw := s.With["password"] != ""
			out = append(out, Publish{Step: s, Ecosystem: model.PyPI, Tool: u, Dir: stepDir, Command: s.Uses, UsesOIDC: oidc && !usesPw})
		case u == "js-devtools/npm-publish" || u == "jsdevtools/npm-publish":
			out = append(out, Publish{Step: s, Ecosystem: model.NPM, Tool: u, Dir: stepDir, Command: s.Uses, UsesOIDC: oidc})
		case u == "changesets/action" && (s.With["publish"] != "" || s.With["publish-script"] != ""):
			cmdline := s.With["publish"] + s.With["publish-script"]
			// changesets runs the given script to publish; resolve it, but it publishes either way.
			out = publishFromRun(s, cmdline, stepDir, oidc, repo, 0)
			if len(out) == 0 {
				out = append(out, Publish{Step: s, Ecosystem: model.NPM, Tool: u, Dir: stepDir, Command: cmdline, UsesOIDC: oidc})
			}
		case u == "cycjimmy/semantic-release-action":
			out = append(out, Publish{Step: s, Ecosystem: model.NPM, Tool: u, Dir: stepDir, Command: s.Uses, UsesOIDC: oidc})
		case strings.HasPrefix(u, "docker/build-push-action") && strings.EqualFold(s.With["push"], "true"):
			out = append(out, Publish{Step: s, Ecosystem: model.Docker, Tool: u, Dir: stepDir, Command: s.Uses})
		}
		return out
	}
	return publishFromRun(s, s.Run, stepDir, oidc, repo, 0)
}

// scriptFor returns the package.json script body for name, looking in dir then the repo root.
func scriptFor(repo *model.Repo, dir, name string) string {
	if repo == nil {
		return ""
	}
	var root string
	for _, m := range repo.Manifests {
		if m.Ecosystem != model.NPM || m.Scripts == nil {
			continue
		}
		mdir := path.Dir(m.Path)
		if mdir == "." {
			mdir = ""
		}
		if body, ok := m.Scripts[name]; ok {
			if mdir == dir {
				return body
			}
			if mdir == "" {
				root = body
			}
		}
	}
	return root
}

func publishFromRun(s *model.Step, run, dir string, oidc bool, repo *model.Repo, depth int) []Publish {
	var out []Publish
	for _, c := range splitCommands(run, dir) {
		w := normalizePython(c.words)
		if w[0] == "npx" || w[0] == "bunx" || (w[0] == "pnpm" && len(w) > 1 && w[1] == "exec") || (w[0] == "yarn" && len(w) > 1 && (w[1] == "dlx" || w[1] == "exec")) {
			if w[0] == "pnpm" || w[0] == "yarn" {
				w = w[1:]
			}
			w = w[1:]
			for len(w) > 0 && strings.HasPrefix(w[0], "-") {
				w = w[1:]
			}
			if len(w) == 0 {
				continue
			}
		}
		tool := w[0]
		sub := ""
		if len(w) > 1 {
			sub = w[1]
		}
		add := func(eco model.Ecosystem) {
			out = append(out, Publish{Step: s, Ecosystem: eco, Tool: tool, Dir: c.dir, Command: c.raw, UsesOIDC: oidc})
		}
		switch {
		case (tool == "npm" || tool == "pnpm" || tool == "bun") && sub == "publish":
			add(model.NPM)
		case tool == "npm" && sub == "stage" && len(w) > 2 && w[2] == "publish":
			add(model.NPM)
		case tool == "yarn" && (sub == "publish" || (sub == "npm" && len(w) > 2 && w[2] == "publish")):
			add(model.NPM)
		case (tool == "changeset" || tool == "lerna") && sub == "publish":
			add(model.NPM)
		case tool == "semantic-release" || tool == "release-it" || tool == "np":
			add(model.NPM)
		case tool == "twine" && sub == "upload":
			add(model.PyPI)
		case (tool == "uv" || tool == "poetry" || tool == "flit" || tool == "hatch" || tool == "pdm") && sub == "publish":
			add(model.PyPI)
		case tool == "docker" && (sub == "push" || (sub == "buildx" && has(w, "--push"))):
			add(model.Docker)
		case depth < 3 && (tool == "npm" || tool == "pnpm" || tool == "yarn" || tool == "bun"):
			// npm run X / pnpm run X / pnpm X / yarn X / bun run X
			name := sub
			if sub == "run" || sub == "run-script" {
				if len(w) < 3 {
					continue
				}
				name = w[2]
			}
			if name == "" || strings.HasPrefix(name, "-") {
				continue
			}
			if body := scriptFor(repo, c.dir, name); body != "" {
				for _, p := range publishFromRun(s, body, c.dir, oidc, repo, depth+1) {
					p.Command = c.raw + " → " + p.Command
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// secretRefRe matches ${{ secrets.NAME }} and secrets['NAME'].
var secretRefRe = regexp.MustCompile(`secrets(?:\.([A-Za-z0-9_-]+)|\[\s*['"]([A-Za-z0-9_-]+)['"]\s*\])`)

// SecretRefs returns secret names referenced in s.
func SecretRefs(s string) []string {
	var out []string
	for _, m := range secretRefRe.FindAllStringSubmatch(s, -1) {
		n := m[1]
		if n == "" {
			n = m[2]
		}
		out = append(out, n)
	}
	return out
}

// CredKind classifies a secret by name.
func CredKind(name string) string {
	n := strings.ToUpper(name)
	switch {
	case n == "GITHUB_TOKEN":
		return "github-token"
	case strings.Contains(n, "NPM") || n == "NODE_AUTH_TOKEN":
		return "npm-publish"
	case strings.Contains(n, "PYPI") || strings.HasPrefix(n, "TWINE"):
		return "pypi-publish"
	case strings.Contains(n, "DOCKER") || strings.Contains(n, "GHCR") || strings.Contains(n, "REGISTRY") || strings.Contains(n, "QUAY"):
		return "container-push"
	case strings.Contains(n, "PAT") || n == "GH_TOKEN" || strings.HasPrefix(n, "GH_") || strings.Contains(n, "GITHUB") || strings.Contains(n, "RELEASE_TOKEN"):
		return "github-pat"
	case strings.HasPrefix(n, "AWS") || strings.HasPrefix(n, "GCP") || strings.HasPrefix(n, "GOOGLE") || strings.HasPrefix(n, "AZURE") ||
		strings.HasPrefix(n, "ARM_") || strings.Contains(n, "KUBECONFIG") || strings.Contains(n, "SA_KEY") || strings.Contains(n, "SERVICE_ACCOUNT"):
		return "cloud"
	case strings.Contains(n, "SSH") || strings.Contains(n, "DEPLOY_KEY"):
		return "ssh-key"
	}
	return "secret"
}

// CloudAuthAction reports whether a `uses:` step exchanges OIDC / secrets for cloud credentials.
func CloudAuthAction(uses string) string {
	u := strings.ToLower(strings.SplitN(uses, "@", 2)[0])
	switch u {
	case "aws-actions/configure-aws-credentials":
		return "aws"
	case "google-github-actions/auth":
		return "gcp"
	case "azure/login":
		return "azure"
	}
	return ""
}
