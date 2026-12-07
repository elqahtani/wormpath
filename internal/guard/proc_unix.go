//go:build !windows

package guard

import (
	"os"
	"syscall"
)

func killPID(pid int) { _ = syscall.Kill(pid, syscall.SIGKILL) }

// lockFile takes an exclusive advisory lock so concurrent scripts append whole lines.
func lockFile(f *os.File) func() {
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX) != nil {
		return func() {}
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
}
