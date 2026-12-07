//go:build linux

package guard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SandboxArg is the hidden argv[1] that turns the wormpath binary into the sandbox helper.
const SandboxArg = "__guard-sandbox"

// sandbox modes recorded in ScriptRun.Sandbox
const (
	modeNotify = "no_new_privs+seccomp (attempts reported)"
	modeErrno  = "no_new_privs+seccomp (attempts not reported: kernel lacks user notification)"
)

// denied: privileged operations an install script never needs. Each attempt is reported
// to the guard and answered with EPERM.
var denied = map[uintptr]string{
	unix.SYS_BPF:               "bpf",
	unix.SYS_INIT_MODULE:       "init_module",
	unix.SYS_FINIT_MODULE:      "finit_module",
	unix.SYS_KEXEC_LOAD:        "kexec_load",
	unix.SYS_KEXEC_FILE_LOAD:   "kexec_file_load",
	unix.SYS_MOUNT:             "mount",
	unix.SYS_UMOUNT2:           "umount2",
	unix.SYS_OPEN_TREE:         "open_tree",
	unix.SYS_MOVE_MOUNT:        "move_mount",
	unix.SYS_FSOPEN:            "fsopen",
	unix.SYS_FSCONFIG:          "fsconfig",
	unix.SYS_FSMOUNT:           "fsmount",
	unix.SYS_FSPICK:            "fspick",
	unix.SYS_PTRACE:            "ptrace",
	unix.SYS_PROCESS_VM_READV:  "process_vm_readv",
	unix.SYS_PROCESS_VM_WRITEV: "process_vm_writev",
	unix.SYS_PIDFD_GETFD:       "pidfd_getfd",
	unix.SYS_PERF_EVENT_OPEN:   "perf_event_open",
}

// observed: allowed, but the guard looks at them (to report privilege-escalation attempts).
var observed = map[uintptr]string{
	unix.SYS_EXECVE:   "execve",
	unix.SYS_EXECVEAT: "execveat",
}

var escalationBins = map[string]bool{"sudo": true, "su": true, "doas": true, "pkexec": true, "run0": true}

const (
	retAllow  = 0x7fff0000
	retErrno  = 0x00050000
	retNotify = 0x7fc00000
)

func nativeArch() uint32 {
	switch runtime.GOARCH {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64
	}
	return 0
}

// buildFilter assembles the classic-BPF seccomp program.
func buildFilter(notify bool) []unix.SockFilter {
	const (
		ldW  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge  = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		retK = unix.BPF_RET | unix.BPF_K
	)
	eperm := uint32(retErrno | uint32(unix.EPERM))
	deny := eperm
	watch := uint32(retAllow)
	if notify {
		deny, watch = retNotify, retNotify
	}
	f := []unix.SockFilter{
		{Code: ldW, K: 4}, // seccomp_data.arch
		{Code: jeq, Jt: 1, Jf: 0, K: nativeArch()},
		{Code: retK, K: eperm}, // non-native ABI (e.g. int 0x80 / compat): deny everything
		{Code: ldW, K: 0},      // seccomp_data.nr
	}
	if runtime.GOARCH == "amd64" {
		f = append(f, unix.SockFilter{Code: jge, Jt: 0, Jf: 1, K: 0x40000000}, unix.SockFilter{Code: retK, K: eperm}) // x32 ABI
	}
	for nr := range denied {
		f = append(f, unix.SockFilter{Code: jeq, Jt: 0, Jf: 1, K: uint32(nr)}, unix.SockFilter{Code: retK, K: deny})
	}
	for nr := range observed {
		f = append(f, unix.SockFilter{Code: jeq, Jt: 0, Jf: 1, K: uint32(nr)}, unix.SockFilter{Code: retK, K: watch})
	}
	return append(f, unix.SockFilter{Code: retK, K: retAllow})
}

// SandboxExec is the helper: it confines itself and execs the real shell. The confinement
// (no_new_privs + seccomp) is inherited by every process the install script starts.
// The seccomp listener fd is passed to the guard over fd 3 before the exec.
func SandboxExec(args []string) int {
	if len(args) < 1 {
		return 2
	}
	runtime.LockOSThread() // the filter and no_new_privs apply to this thread, which then execs
	sock := 3
	fail := func(msg string, err error) int {
		fmt.Fprintf(os.Stderr, "wormpath guard: sandbox: %s: %v\n", msg, err)
		return 126
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fail("no_new_privs", err)
	}
	listener := -1
	for _, notify := range []bool{true, false} {
		filter := buildFilter(notify)
		prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
		flags := uintptr(0)
		if notify {
			flags = unix.SECCOMP_FILTER_FLAG_NEW_LISTENER
		}
		r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags, uintptr(unsafe.Pointer(&prog)))
		if errno == 0 {
			if notify {
				listener = int(r)
			}
			break
		}
		if !notify {
			return fail("seccomp", errno)
		}
	}
	var rights []byte
	if listener >= 0 {
		rights = unix.UnixRights(listener)
	}
	if err := unix.Sendmsg(sock, []byte{1}, rights, nil, 0); err != nil {
		return fail("hand listener to guard", err)
	}
	if listener >= 0 {
		unix.Close(listener)
	}
	unix.Close(sock)
	path, err := exec.LookPath(args[0])
	if err != nil {
		return fail("find shell", err)
	}
	err = syscall.Exec(path, args, os.Environ())
	return fail("exec", err)
}

// sandbox is the guard side of one sandboxed script.
type sandbox struct {
	parent   int
	listener int
	mode     string
	mu       sync.Mutex
	attempts []Attempt
	stop     chan struct{}
	done     chan struct{}
}

// prepareSandbox wraps cmd so that it runs through the sandbox helper.
func prepareSandbox(cmd *exec.Cmd, self string) (*sandbox, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	child := os.NewFile(uintptr(fds[1]), "guard-sandbox")
	cmd.ExtraFiles = append(cmd.ExtraFiles, child) // becomes fd 3
	cmd.Args = append([]string{self, SandboxArg}, cmd.Args...)
	cmd.Path = self
	return &sandbox{parent: fds[0], listener: -1, stop: make(chan struct{}), done: make(chan struct{})}, nil
}

// start receives the listener and serves notifications until stopped.
func (s *sandbox) start(childEnd *os.File) {
	childEnd.Close()
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	_ = unix.SetsockoptTimeval(s.parent, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 10})
	_, oobn, _, _, err := unix.Recvmsg(s.parent, buf, oob, 0)
	unix.Close(s.parent)
	if err == nil && oobn > 0 {
		if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil && len(msgs) > 0 {
			if fds, err := unix.ParseUnixRights(&msgs[0]); err == nil && len(fds) > 0 {
				s.listener = fds[0]
			}
		}
	}
	switch {
	case s.listener >= 0:
		s.mode = modeNotify
		go s.serve()
		return
	case err == nil:
		s.mode = modeErrno
	default:
		s.mode = "off: helper did not report (" + err.Error() + ")"
	}
	close(s.done)
}

// seccomp_notif / seccomp_notif_resp (linux/seccomp.h)
type notif struct {
	ID    uint64
	PID   uint32
	Flags uint32
	NR    int32
	Arch  uint32
	IP    uint64
	Args  [6]uint64
}

type notifResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

func (s *sandbox) serve() {
	defer close(s.done)
	for {
		select {
		case <-s.stop:
			return
		default:
		}
		pfd := []unix.PollFd{{Fd: int32(s.listener), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, 100)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return
		}
		if n == 0 || pfd[0].Revents&unix.POLLIN == 0 {
			if pfd[0].Revents&unix.POLLHUP != 0 {
				return // no task uses the filter any more
			}
			continue
		}
		var req notif
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(s.listener), unix.SECCOMP_IOCTL_NOTIF_RECV, uintptr(unsafe.Pointer(&req))); e != 0 {
			continue
		}
		resp := notifResp{ID: req.ID}
		nr := uintptr(req.NR)
		if name, ok := denied[nr]; ok {
			resp.Error = -int32(unix.EPERM)
			s.record(Attempt{PID: int(req.PID), Comm: comm(int(req.PID)), Syscall: name, Action: "denied", Detail: describeDenied(name)})
		} else if name, ok := observed[nr]; ok {
			resp.Flags = unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE
			ptr := req.Args[0]
			if name == "execveat" {
				ptr = req.Args[1]
			}
			if p := readString(int(req.PID), ptr); escalationBins[filepath.Base(p)] {
				s.record(Attempt{PID: int(req.PID), Comm: comm(int(req.PID)), Syscall: name, Action: "denied by no_new_privs",
					Detail: "tried to gain root with " + p})
			}
		} else {
			resp.Flags = unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE
		}
		unix.Syscall(unix.SYS_IOCTL, uintptr(s.listener), unix.SECCOMP_IOCTL_NOTIF_SEND, uintptr(unsafe.Pointer(&resp)))
	}
}

func (s *sandbox) record(a Attempt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.attempts {
		p := &s.attempts[i]
		if p.PID == a.PID && p.Comm == a.Comm && p.Syscall == a.Syscall && p.Detail == a.Detail {
			p.Count++
			return
		}
	}
	if len(s.attempts) < 200 {
		a.Count = 1
		s.attempts = append(s.attempts, a)
	}
}

// finish stops serving. Processes still confined afterwards get ENOSYS for the watched
// syscalls (exec included), which keeps lingering implants contained.
func (s *sandbox) finish() []Attempt {
	select {
	case <-s.done:
	default:
		time.Sleep(50 * time.Millisecond)
		close(s.stop)
		<-s.done
	}
	if s.listener >= 0 {
		unix.Close(s.listener)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts
}

func comm(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return strings.TrimSpace(string(b))
}

// readString reads a NUL-terminated string from another process (the guard is its ancestor).
func readString(pid int, addr uint64) string {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, _ := f.ReadAt(buf, int64(addr))
	if i := strings.IndexByte(string(buf[:n]), 0); i >= 0 {
		return string(buf[:i])
	}
	return string(buf[:n])
}

func describeDenied(name string) string {
	switch name {
	case "bpf", "perf_event_open":
		return "tried to load or attach an eBPF program"
	case "init_module", "finit_module":
		return "tried to load a kernel module"
	case "kexec_load", "kexec_file_load":
		return "tried to replace the running kernel"
	case "ptrace", "process_vm_readv", "process_vm_writev", "pidfd_getfd":
		return "tried to read or modify another process (e.g. secrets in Runner.Worker memory)"
	default:
		return "tried to change mounts (e.g. hide a process under /proc)"
	}
}

var _ = binary.LittleEndian // keep encoding/binary available for future arg decoding

// sandboxSupported reports whether this platform can confine scripts.
func sandboxSupported() bool { return nativeArch() != 0 }
