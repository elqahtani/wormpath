//go:build !linux

package guard

import (
	"os"
	"runtime"
	"time"
)

// BootNS is only meaningful on Linux; elsewhere monotonic-ish wall time is used so that
// script windows still order correctly.
func BootNS() int64 { return time.Now().UnixNano() }

// Options tunes a snapshot.
type Options struct {
	SkipHiddenScan bool
	PIDMax         int
}

// Take captures what is observable on non-Linux hosts: persistence files only.
func Take(o Options) *Snapshot {
	s := &Snapshot{Taken: time.Now().UTC(), BootNS: BootNS(), Platform: runtime.GOOS}
	s.Host, _ = os.Hostname()
	s.Files = collectFiles(persistencePaths(false))
	s.Warnings = append(s.Warnings, "BPF, hidden-process and process checks are Linux-only; only persistence files are watched on "+runtime.GOOS)
	return s
}

func listProcs() []Proc { return nil }
