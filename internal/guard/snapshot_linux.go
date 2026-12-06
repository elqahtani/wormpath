//go:build linux

package guard

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// BootNS returns CLOCK_BOOTTIME in nanoseconds (the clock BPF load times use).
func BootNS() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0
	}
	return ts.Nano()
}

// Options tunes a snapshot.
type Options struct {
	SkipHiddenScan bool
	PIDMax         int // 0 = read /proc/sys/kernel/pid_max
}

// Take captures the host state.
func Take(o Options) *Snapshot {
	s := &Snapshot{Taken: time.Now().UTC(), BootNS: BootNS(), Platform: "linux"}
	s.Host, _ = os.Hostname()
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		s.Kernel = unix.ByteSliceToString(u.Release[:])
	}
	s.Lockdown = lockdownMode()
	s.UnprivBPF = strings.TrimSpace(readSmall("/proc/sys/kernel/unprivileged_bpf_disabled"))
	s.BPF, s.BPFErr = listBPF()
	s.Procs = listProcs()
	if !o.SkipHiddenScan {
		s.Hidden = findHidden(s.Procs, o.PIDMax)
	}
	files := collectFiles(persistencePaths(false))
	for k, v := range collectFiles(runnerPaths(s.Procs)) {
		files[k] = v
	}
	s.Files = files
	if os.Geteuid() != 0 {
		s.Warnings = append(s.Warnings, "not running as root: BPF programs, other users' processes and environments may be invisible (run with sudo on CI)")
	}
	return s
}

func readSmall(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func lockdownMode() string {
	raw := readSmall("/sys/kernel/security/lockdown")
	if i := strings.Index(raw, "["); i >= 0 {
		if j := strings.Index(raw[i:], "]"); j > 0 {
			return raw[i+1 : i+j]
		}
	}
	return strings.TrimSpace(raw)
}

func listBPF() ([]BPFProg, string) {
	var out []BPFProg
	id := ebpf.ProgramID(0)
	for {
		next, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return out, fmt.Sprintf("cannot enumerate BPF programs: %v", err)
		}
		id = next
		p, err := ebpf.NewProgramFromID(next)
		if err != nil {
			continue // unloaded meanwhile
		}
		bp := BPFProg{ID: uint32(next), UID: -1}
		if info, err := p.Info(); err == nil {
			bp.Name, bp.Type, bp.Tag = info.Name, info.Type.String(), info.Tag
			if lt, ok := info.LoadTime(); ok {
				bp.LoadBootNS = int64(lt)
			}
			if uid, ok := info.CreatedByUID(); ok {
				bp.UID = int64(uid)
			}
		}
		p.Close()
		out = append(out, bp)
	}
	return out, ""
}

// listProcs reads every process listed in /proc.
func listProcs() []Proc {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []Proc
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if p, ok := readProc(pid); ok {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

func readProc(pid int) (Proc, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil || len(stat) == 0 {
		return Proc{}, false
	}
	p := Proc{PID: pid, UID: -1}
	// comm is in parentheses and may contain spaces.
	l, r := bytes.IndexByte(stat, '('), bytes.LastIndexByte(stat, ')')
	if l < 0 || r < l {
		return Proc{}, false
	}
	p.Comm = string(stat[l+1 : r])
	f := strings.Fields(string(stat[r+1:]))
	if len(f) > 19 {
		p.PPID, _ = strconv.Atoi(f[1])
		p.StartTicks, _ = strconv.ParseUint(f[19], 10, 64)
	}
	p.Exe, _ = os.Readlink(dir + "/exe")
	if cl, err := os.ReadFile(dir + "/cmdline"); err == nil {
		c := strings.TrimRight(strings.ReplaceAll(string(cl), "\x00", " "), " ")
		if len(c) > 300 {
			c = c[:300] + "…"
		}
		p.Cmdline = c
	}
	if st, err := os.ReadFile(dir + "/status"); err == nil {
		for _, ln := range strings.Split(string(st), "\n") {
			if strings.HasPrefix(ln, "Uid:") {
				if fs := strings.Fields(ln); len(fs) > 1 {
					p.UID, _ = strconv.Atoi(fs[1])
				}
			}
		}
	}
	if env, err := os.ReadFile(dir + "/environ"); err == nil {
		for _, kv := range bytes.Split(env, []byte{0}) {
			switch {
			case bytes.HasPrefix(kv, []byte("RUNNER_TRACKING_ID=")):
				p.RunnerTracking = string(kv[len("RUNNER_TRACKING_ID="):])
				if p.RunnerTracking == "" {
					p.RunnerTracking = "<empty>"
				}
			case bytes.HasPrefix(kv, []byte("GITHUB_RUN_ID=")), bytes.HasPrefix(kv, []byte("GITHUB_ACTIONS=")):
				p.JobEnv = true
			case bytes.HasPrefix(kv, []byte(TagEnv+"=")):
				p.GuardTag = string(kv[len(TagEnv)+1:])
			}
		}
	} else {
		p.RunnerTracking = "?"
	}
	return p, true
}

// findHidden cross-checks two views of the process table:
//   - kernel view: kill(pid, 0) succeeds for every live task, regardless of /proc filtering
//   - user view: readdir(/proc), which getdents-hooking rootkits filter, and /proc/<pid>
//     contents, which bind-mount tricks mask.
func findHidden(listed []Proc, pidMax int) []HiddenProc {
	if pidMax <= 0 {
		pidMax, _ = strconv.Atoi(strings.TrimSpace(readSmall("/proc/sys/kernel/pid_max")))
		if pidMax <= 0 || pidMax > 1<<22 {
			pidMax = 1 << 22
		}
	}
	names := map[int]bool{}
	if ents, err := os.ReadDir("/proc"); err == nil {
		for _, e := range ents {
			if pid, err := strconv.Atoi(e.Name()); err == nil {
				names[pid] = true
			}
		}
	}
	var out []HiddenProc
	seen := map[int]bool{}

	// 1. Mount masking: something mounted over /proc/<pid>.
	for _, mp := range procMounts() {
		pid, _ := strconv.Atoi(strings.TrimPrefix(mp, "/proc/"))
		if pid > 0 && alive(pid) && !seen[pid] {
			seen[pid] = true
			out = append(out, HiddenProc{PID: pid, How: "a filesystem is mounted over " + mp + " (ps/top see an empty entry)"})
		}
	}
	// 2. Listed but its /proc entry is empty or unreadable while the task is alive.
	for pid := range names {
		if seen[pid] {
			continue
		}
		if _, err := os.Stat(fmt.Sprintf("/proc/%d/stat", pid)); err != nil && alive(pid) {
			seen[pid] = true
			out = append(out, HiddenProc{PID: pid, How: "/proc entry is empty or unreadable but the process is alive"})
		}
	}
	// 3. Alive according to the kernel but not listed by readdir(/proc).
	for pid := 1; pid <= pidMax; pid++ {
		if names[pid] || seen[pid] || !alive(pid) {
			continue
		}
		// Threads are reachable by kill() and /proc/<tid> but never listed: skip them.
		tgid, comm, readable := statusTgid(pid)
		if readable && tgid != pid {
			continue
		}
		time.Sleep(time.Millisecond) // re-check to avoid races with short-lived processes
		if !alive(pid) {
			continue
		}
		if ents, err := os.ReadDir("/proc"); err == nil && containsName(ents, pid) {
			continue
		}
		how := "alive (kill -0) but missing from the /proc directory listing"
		if !readable {
			how += "; /proc/<pid> is also unreadable"
		}
		seen[pid] = true
		out = append(out, HiddenProc{PID: pid, How: how, Comm: comm})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

func alive(pid int) bool {
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

func statusTgid(pid int) (int, string, bool) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, "", false
	}
	defer f.Close()
	tgid, comm := 0, ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ln := sc.Text()
		if strings.HasPrefix(ln, "Tgid:") {
			tgid, _ = strconv.Atoi(strings.TrimSpace(ln[5:]))
		} else if strings.HasPrefix(ln, "Name:") {
			comm = strings.TrimSpace(ln[5:])
		}
	}
	return tgid, comm, tgid != 0
}

func containsName(ents []os.DirEntry, pid int) bool {
	s := strconv.Itoa(pid)
	for _, e := range ents {
		if e.Name() == s {
			return true
		}
	}
	return false
}

// procMounts returns mount points of the form /proc/<pid>.
func procMounts() []string {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 5 {
			continue
		}
		mp := fs[4]
		if strings.HasPrefix(mp, "/proc/") {
			rest := strings.TrimPrefix(mp, "/proc/")
			if _, err := strconv.Atoi(rest); err == nil {
				out = append(out, mp)
			}
		}
	}
	return out
}

// runnerPaths watches executables next to the GitHub runner processes.
func runnerPaths(procs []Proc) []string {
	dirs := map[string]bool{}
	for _, p := range procs {
		if (p.Comm == "Runner.Worker" || p.Comm == "Runner.Listener") && p.Exe != "" {
			dirs[filepath.Dir(p.Exe)] = true
		}
	}
	var out []string
	for d := range dirs {
		out = append(out, filepath.Join(d, "Runner.*"), filepath.Join(d, "*.so"), filepath.Join(d, "*.sh"))
	}
	return out
}
