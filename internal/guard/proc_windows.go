//go:build windows

package guard

import "os"

func killPID(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

// lockFile is a no-op on Windows: O_APPEND writes of one JSON line are used as-is.
func lockFile(*os.File) func() { return func() {} }
