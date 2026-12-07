//go:build !linux

package guard

import (
	"errors"
	"os"
	"os/exec"
)

// SandboxArg is the hidden argv[1] that turns the wormpath binary into the sandbox helper.
const SandboxArg = "__guard-sandbox"

type sandbox struct{ mode string }

// SandboxExec is only available on Linux.
func SandboxExec(args []string) int { return 2 }

func prepareSandbox(cmd *exec.Cmd, self string) (*sandbox, error) {
	return nil, errors.New("sandboxing is Linux-only")
}
func (s *sandbox) start(childEnd *os.File) {}
func (s *sandbox) finish() []Attempt       { return nil }
func sandboxSupported() bool               { return false }
