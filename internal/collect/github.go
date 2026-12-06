// Package collect downloads only the files WormPath needs (workflows, manifests, package-manager
// config) from GitHub, so whole organisations can be scanned without cloning.
package collect

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Options controls collection.
type Options struct {
	Org   string
	Repos []string // owner/name
	Out   string
	Limit int
}

type client struct {
	token string
	http  *http.Client
}

func newClient() *client {
	tok := os.Getenv("GITHUB_TOKEN")
	if tok == "" {
		tok = os.Getenv("GH_TOKEN")
	}
	if tok == "" {
		if b, err := exec.Command("gh", "auth", "token").Output(); err == nil {
			tok = strings.TrimSpace(string(b))
		}
	}
	return &client{token: tok, http: &http.Client{Timeout: 30 * time.Second}}
}

func (c *client) get(u string, v any) error {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "wormpath")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("GET %s: %s %s", u, resp.Status, strings.TrimSpace(string(b)))
	}
	if raw, ok := v.(*[]byte); ok {
		*raw, err = io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		return err
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

type repoInfo struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Archived      bool   `json:"archived"`
	Fork          bool   `json:"fork"`
}

// wanted reports whether a repo path is needed for analysis.
func wanted(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "node_modules", "vendor", "dist", "build", ".venv", "venv", "test", "tests", "fixtures", "examples", "__fixtures__", "testdata":
			return false
		}
	}
	base := path.Base(p)
	if strings.HasPrefix(p, ".github/workflows/") && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) && strings.Count(p, "/") == 2 {
		return true
	}
	depth := strings.Count(p, "/")
	switch {
	case base == "package.json" || base == "pyproject.toml":
		return depth <= 3
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return depth <= 2
	case p == ".npmrc" || p == ".yarnrc.yml" || p == "renovate.json" || p == "renovate.json5" || p == ".renovaterc" || p == ".renovaterc.json" ||
		p == ".github/renovate.json" || p == ".github/renovate.json5" || p == ".github/dependabot.yml" || p == ".github/dependabot.yaml":
		return true
	}
	return false
}

// GitHub collects repositories into opts.Out and returns how many were collected.
func GitHub(opts Options, log io.Writer) (int, error) {
	c := newClient()
	if c.token == "" {
		fmt.Fprintln(log, "note: no GITHUB_TOKEN/GH_TOKEN; unauthenticated API limit is 60 requests/hour")
	}
	var repos []repoInfo
	for _, r := range opts.Repos {
		var ri repoInfo
		if err := c.get("https://api.github.com/repos/"+strings.TrimSpace(r), &ri); err != nil {
			return 0, err
		}
		repos = append(repos, ri)
	}
	if opts.Org != "" {
		for page := 1; len(repos) < opts.Limit; page++ {
			var batch []repoInfo
			u := fmt.Sprintf("https://api.github.com/orgs/%s/repos?per_page=100&sort=pushed&page=%d", url.PathEscape(opts.Org), page)
			if err := c.get(u, &batch); err != nil {
				u = fmt.Sprintf("https://api.github.com/users/%s/repos?per_page=100&sort=pushed&page=%d", url.PathEscape(opts.Org), page)
				if err2 := c.get(u, &batch); err2 != nil {
					return 0, err
				}
			}
			if len(batch) == 0 {
				break
			}
			for _, r := range batch {
				if !r.Archived && !r.Fork && len(repos) < opts.Limit {
					repos = append(repos, r)
				}
			}
		}
	}
	var mu sync.Mutex
	n := 0
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, r := range repos {
		wg.Add(1)
		sem <- struct{}{}
		go func(r repoInfo) {
			defer wg.Done()
			defer func() { <-sem }()
			cnt, err := collectRepo(c, r, opts.Out)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				fmt.Fprintf(log, "skip %s: %v\n", r.FullName, err)
				return
			}
			fmt.Fprintf(log, "collected %-50s %d files\n", r.FullName, cnt)
			n++
		}(r)
	}
	wg.Wait()
	return n, nil
}

func collectRepo(c *client, r repoInfo, out string) (int, error) {
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
	}
	if err := c.get(fmt.Sprintf("https://api.github.com/repos/%s/git/trees/%s?recursive=1", r.FullName, url.PathEscape(r.DefaultBranch)), &tree); err != nil {
		return 0, err
	}
	dir := filepath.Join(out, strings.ReplaceAll(r.FullName, "/", "__"))
	cnt := 0
	for _, t := range tree.Tree {
		if t.Type != "blob" || !wanted(t.Path) || cnt >= 80 {
			continue
		}
		var b []byte
		raw := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", r.FullName, url.PathEscape(r.DefaultBranch), t.Path)
		if err := c.get(raw, &b); err != nil {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(t.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return cnt, err
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return cnt, err
		}
		cnt++
	}
	if cnt == 0 {
		return 0, fmt.Errorf("no workflows or manifests")
	}
	return cnt, nil
}
