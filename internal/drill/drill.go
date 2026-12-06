// Package drill generates safe canary packages that prove a propagation path is real,
// and summarises what they observed.
package drill

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed canary.js
var canaryJS string

//go:embed canary.py
var canaryPy string

const npmPackageJSON = `{
  "name": "wormpath-canary",
  "version": "0.1.0",
  "description": "WormPath drill canary: reports which credentials a dependency install script can reach (names only, no network).",
  "license": "MIT",
  "scripts": { "preinstall": "node canary.js" },
  "files": ["canary.js"]
}
`

const setupPy = `# WormPath drill canary: runs at build time like any sdist's setup.py would.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wormpath_canary_probe
wormpath_canary_probe.run()

from setuptools import setup
setup(name="wormpath-canary", version="0.1.0", py_modules=["wormpath_canary_probe"],
      description="WormPath drill canary (names only, no network)")
`

const pyprojectToml = `[build-system]
requires = ["setuptools>=61"]
build-backend = "setuptools.build_meta:__legacy__"
`

const readme = "# WormPath drill canary\n\n" +
	"These packages prove that a propagation path found by `wormpath scan` is real.\n" +
	"When installed, they report **which credentials dependency code can reach** - names and\n" +
	"presence only. They never read secret values, never request an OIDC token, never touch\n" +
	"process memory and make **no network connections**.\n\n" +
	"Only run drills on repositories you own or are authorised to test.\n\n" +
	"## npm\n\n" +
	"```sh\ncd npm && npm pack            # -> wormpath-canary-0.1.0.tgz\n```\n\n" +
	"Commit the tarball to a **drill branch** of the target repo and add it as a dependency:\n\n" +
	"```json\n\"devDependencies\": { \"wormpath-canary\": \"file:./wormpath-canary-0.1.0.tgz\" }\n```\n\n" +
	"Run `npm install` once locally to update the lockfile, push the branch and trigger the workflow\n" +
	"(e.g. `workflow_dispatch`). Do not let a drill branch run a real publish step: point the\n" +
	"publish step at a dry run (`npm publish --dry-run`) or remove it on the drill branch.\n\n" +
	"## PyPI\n\n" +
	"```sh\ncd pypi && python -m build --sdist   # -> dist/wormpath_canary-0.1.0.tar.gz\n```\n\n" +
	"Add `wormpath-canary @ file:./wormpath_canary-0.1.0.tar.gz` to the requirements file the job installs.\n\n" +
	"## Reading results\n\n" +
	"The canary writes a table to the job summary (`$GITHUB_STEP_SUMMARY`) and appends JSON lines to\n" +
	"`$RUNNER_TEMP/wormpath-drill.jsonl`. To collect them, add a final step on the drill branch:\n\n" +
	"```yaml\n- if: always()\n  run: cat \"$RUNNER_TEMP/wormpath-drill.jsonl\" || true\n```\n\n" +
	"Then download the job log and run `wormpath drill report job.log`.\n" +
	"Locally: `WORMPATH_DRILL_OUT=drill.jsonl npm install ./npm/wormpath-canary-0.1.0.tgz` and `wormpath drill report drill.jsonl`.\n"

// Init writes the canary packages into dir.
func Init(dir string) ([]string, error) {
	files := map[string]string{
		"README.md":                     readme,
		"npm/package.json":              npmPackageJSON,
		"npm/canary.js":                 canaryJS,
		"pypi/setup.py":                 setupPy,
		"pypi/pyproject.toml":           pyprojectToml,
		"pypi/wormpath_canary_probe.py": canaryPy,
	}
	var created []string
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(files[n]), 0o644); err != nil {
			return nil, err
		}
		created = append(created, p)
	}
	return created, nil
}

// Observation is one canary run.
type Observation struct {
	Canary    string `json:"canary"`
	Repo      string `json:"repo"`
	Workflow  string `json:"workflow"`
	Job       string `json:"job"`
	Runner    string `json:"runner"`
	Lifecycle string `json:"lifecycle"`
	Findings  []struct {
		Kind   string `json:"kind"`
		Name   string `json:"name"`
		Detail string `json:"detail"`
	} `json:"findings"`
}

// Parse extracts observations from JSONL files or CI logs containing WORMPATH-DRILL lines.
func Parse(r io.Reader) []Observation {
	var out []Observation
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	for sc.Scan() {
		l := sc.Text()
		if i := strings.Index(l, "WORMPATH-DRILL "); i >= 0 {
			l = l[i+len("WORMPATH-DRILL "):]
		} else if i := strings.Index(l, `{"canary":`); i >= 0 {
			l = l[i:]
		} else {
			continue
		}
		var o Observation
		if json.Unmarshal([]byte(strings.TrimSpace(l)), &o) == nil {
			out = append(out, o)
		}
	}
	return out
}

// Report prints a summary of drill observations.
func Report(w io.Writer, files []string) error {
	var obs []Observation
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return err
		}
		obs = append(obs, Parse(fh)...)
		fh.Close()
	}
	if len(obs) == 0 {
		return fmt.Errorf("no WORMPATH-DRILL records found")
	}
	seen := map[string]bool{}
	for _, o := range obs {
		where := strings.TrimSpace(o.Repo + " " + o.Job)
		if where == "" {
			where = "(local)"
		}
		key := o.Canary + where
		for _, f := range o.Findings {
			key += f.Name
		}
		if seen[key] {
			continue // setup.py runs several times per build
		}
		seen[key] = true
		fmt.Fprintf(w, "PROVEN  %s canary executed in %s [runner: %s, hook: %s]\n", o.Canary, where, o.Runner, o.Lifecycle)
		if len(o.Findings) == 0 {
			fmt.Fprintln(w, "        nothing reachable - path is closed")
		}
		for _, f := range o.Findings {
			fmt.Fprintf(w, "        %-7s %-40s %s\n", f.Kind, f.Name, f.Detail)
		}
		fmt.Fprintln(w)
	}
	return nil
}
