package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
)

// homeDirs returns the home directories whose persistence files are watched: the invoking
// user (SUDO_USER when running under sudo), the current user and root.
func homeDirs() []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	if su := os.Getenv("SUDO_USER"); su != "" {
		if u, err := user.Lookup(su); err == nil {
			add(u.HomeDir)
		}
	}
	if h, err := os.UserHomeDir(); err == nil {
		add(h)
	}
	if os.Geteuid() == 0 {
		add("/root")
	}
	return out
}

// persistencePaths lists files whose creation or modification indicates persistence.
// Globs are expanded at snapshot time; a created file shows up as a new key.
func persistencePaths(light bool) []string {
	var pats []string
	for _, h := range homeDirs() {
		pats = append(pats,
			filepath.Join(h, ".bashrc"), filepath.Join(h, ".bash_profile"), filepath.Join(h, ".profile"),
			filepath.Join(h, ".zshrc"), filepath.Join(h, ".bash_logout"),
			filepath.Join(h, ".npmrc"), filepath.Join(h, ".yarnrc"), filepath.Join(h, ".yarnrc.yml"),
			filepath.Join(h, ".gitconfig"), filepath.Join(h, ".ssh", "authorized_keys"),
			filepath.Join(h, ".config", "systemd", "user", "*"),
			filepath.Join(h, ".config", "autostart", "*"),
		)
	}
	pats = append(pats, "/etc/ld.so.preload")
	if ws := os.Getenv("GITHUB_WORKSPACE"); ws != "" {
		pats = append(pats, filepath.Join(ws, ".git", "hooks", "*"))
	} else if wd, err := os.Getwd(); err == nil {
		pats = append(pats, filepath.Join(wd, ".git", "hooks", "*"))
	}
	if !light {
		pats = append(pats,
			"/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/etc/profile.d/*",
			"/etc/cron.d/*", "/etc/crontab", "/var/spool/cron/crontabs/*", "/var/spool/cron/*",
			"/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
			"/etc/sudoers", "/etc/sudoers.d/*",
			"/etc/docker/daemon.json",
		)
	}
	return pats
}

// collectFiles fingerprints the expanded watch list.
func collectFiles(patterns []string) map[string]FileState {
	out := map[string]FileState{}
	for _, p := range patterns {
		if strings.ContainsAny(p, "*?[") {
			matches, _ := filepath.Glob(p)
			for _, m := range matches {
				if strings.HasSuffix(m, ".sample") {
					continue // stock git hook templates
				}
				out[m] = fingerprint(m)
			}
			continue
		}
		out[p] = fingerprint(p)
	}
	return out
}

func fingerprint(path string) FileState {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return FileState{}
	}
	fs := FileState{Exists: true, Size: st.Size()}
	if st.Size() > 64<<20 {
		return fs
	}
	f, err := os.Open(path)
	if err != nil {
		fs.Hash = "unreadable"
		return fs
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err == nil {
		fs.Hash = hex.EncodeToString(h.Sum(nil))
	}
	return fs
}

// diffFiles reports created, modified and deleted watched files.
func diffFiles(before, after map[string]FileState) []FileChange {
	var out []FileChange
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	var sorted []string
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		b, a := before[k], after[k]
		switch {
		case !b.Exists && a.Exists:
			out = append(out, FileChange{k, "created"})
		case b.Exists && !a.Exists:
			out = append(out, FileChange{k, "deleted"})
		case b.Exists && a.Exists && (b.Hash != a.Hash || b.Size != a.Size):
			out = append(out, FileChange{k, "modified"})
		}
	}
	return out
}
