package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elqahtani/wormpath/internal/ghactions"
	"github.com/elqahtani/wormpath/internal/manifest"
	"github.com/elqahtani/wormpath/internal/model"
)

const wf = `name: release
on: push
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: co2
        uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - run: |
          npm ci
          npm run build
      - run: npm publish
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
`

func TestFixKeepsValidYAML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".github", "workflows", "release.yml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(wf), 0o644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"x"}`), 0o644)
	r, _ := manifest.LoadRepo("r", dir)
	changes, err := Run([]*model.Repo{r}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 4 { // 2x checkout, npm ci, permissions
		t.Fatalf("expected 4 changes, got %d: %+v", len(changes), changes)
	}
	b, _ := os.ReadFile(p)
	out := string(b)
	parsed, err := ghactions.Parse("r", "x.yml", b)
	if err != nil {
		t.Fatalf("fixed workflow does not parse: %v\n%s", err, out)
	}
	steps := parsed.Jobs[0].Steps
	if steps[0].With["persist-credentials"] != "false" || steps[1].With["persist-credentials"] != "false" || steps[1].With["fetch-depth"] != "0" {
		t.Fatalf("checkout not fixed correctly:\n%s", out)
	}
	if !strings.Contains(out, "npm ci --ignore-scripts") || parsed.Permissions == nil {
		t.Fatalf("npm/permissions not fixed:\n%s", out)
	}
}
