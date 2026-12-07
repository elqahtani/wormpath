// Package guard watches what dependency code actually does at install time and on CI runners:
// it attributes every npm lifecycle script to its package, scrubs secrets from its environment,
// and diffs runner state (BPF programs, hidden or lingering processes, persistence files)
// between the start and the end of a job.
package guard

import (
	"fmt"
	"time"
)

// Snapshot is the observable state of a host at one point in time.
type Snapshot struct {
	Taken     time.Time            `json:"taken"`
	BootNS    int64                `json:"bootNs"` // CLOCK_BOOTTIME, comparable with BPF load times
	Host      string               `json:"host"`
	Platform  string               `json:"platform"`
	Kernel    string               `json:"kernel,omitempty"`
	Lockdown  string               `json:"lockdown,omitempty"`
	UnprivBPF string               `json:"unprivilegedBpfDisabled,omitempty"`
	BPF       []BPFProg            `json:"bpfPrograms"`
	BPFErr    string               `json:"bpfError,omitempty"`
	Procs     []Proc               `json:"processes"`
	Hidden    []HiddenProc         `json:"hiddenProcesses"`
	Files     map[string]FileState `json:"files"`
	Warnings  []string             `json:"warnings,omitempty"`
}

// BPFProg is one loaded eBPF program.
type BPFProg struct {
	ID         uint32 `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	LoadBootNS int64  `json:"loadBootNs"`
	UID        int64  `json:"uid"` // -1 when unknown
}

// Proc is one process as seen through /proc.
type Proc struct {
	PID        int    `json:"pid"`
	PPID       int    `json:"ppid"`
	Comm       string `json:"comm"`
	Exe        string `json:"exe,omitempty"`
	Cmdline    string `json:"cmdline,omitempty"`
	UID        int    `json:"uid"`
	StartTicks uint64 `json:"startTicks"`
	// RunnerTracking is the RUNNER_TRACKING_ID found in the process environment
	// ("" when absent, "?" when the environment was unreadable).
	RunnerTracking string `json:"runnerTrackingId,omitempty"`
	GuardTag       string `json:"guardTag,omitempty"`
	// JobEnv: the environment carries GitHub job variables, i.e. it descends from a job step.
	JobEnv bool `json:"jobEnv,omitempty"`
}

// Key identifies a process across snapshots (PIDs are reused).
func (p Proc) Key() [2]uint64 { return [2]uint64{uint64(p.PID), p.StartTicks} }

// HiddenProc is a process that exists according to the kernel but is missing or
// masked in the /proc view that tools like ps use.
type HiddenProc struct {
	PID  int    `json:"pid"`
	How  string `json:"how"`
	Comm string `json:"comm,omitempty"`
}

// FileState is a cheap fingerprint of a watched file.
type FileState struct {
	Exists bool   `json:"exists"`
	Size   int64  `json:"size"`
	Hash   string `json:"sha256,omitempty"`
}

// ScriptRun is one npm lifecycle script executed through the guard shell.
type ScriptRun struct {
	Package     string       `json:"package"`
	Version     string       `json:"version,omitempty"`
	Event       string       `json:"event"`
	Command     string       `json:"command"`
	Dir         string       `json:"dir"`
	StartBootNS int64        `json:"startBootNs"`
	EndBootNS   int64        `json:"endBootNs"`
	ExitCode    int          `json:"exitCode"`
	SecretsSeen []string     `json:"secretsInEnv,omitempty"`
	Scrubbed    bool         `json:"scrubbed"`
	Survivors   []Proc       `json:"survivors,omitempty"`
	Killed      bool         `json:"survivorsKilled,omitempty"`
	FileChanges []FileChange `json:"fileChanges,omitempty"`
	Sandbox     string       `json:"sandbox,omitempty"`
	Attempts    []Attempt    `json:"blockedAttempts,omitempty"`
}

// Attempt is a privileged operation an install script tried inside the sandbox.
type Attempt struct {
	PID     int    `json:"pid"`
	Comm    string `json:"comm"`
	Syscall string `json:"syscall"`
	Action  string `json:"action"`
	Detail  string `json:"detail"`
	Count   int    `json:"count,omitempty"` // repeats of the same attempt (loaders retry)
}

// Times renders the repeat count for reports ("" for a single attempt).
func (a Attempt) Times() string {
	if a.Count > 1 {
		return fmt.Sprintf(" (x%d)", a.Count)
	}
	return ""
}

// Label renders pkg@version (event).
func (s ScriptRun) Label() string {
	l := s.Package
	if s.Version != "" {
		l += "@" + s.Version
	}
	return l + " (" + s.Event + ")"
}

// FileChange describes a watched file that changed.
type FileChange struct {
	Path   string `json:"path"`
	Change string `json:"change"` // created | modified | deleted
}

// Finding is one guard result.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence,omitempty"`
	Package  string   `json:"package,omitempty"`
}

// SeverityRank orders severities.
var SeverityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

// Rule documents a guard check.
type Rule struct{ ID, Severity, Title, Help string }

// Rules lists the guard checks.
var Rules = []Rule{
	{"WG001", "critical", "New eBPF program loaded during the job",
		"A BPF program appeared that was not loaded at baseline. Supply-chain malware (e.g. IronWorm, 2026) installs eBPF rootkits from install scripts; the load time is matched to the lifecycle script that was running."},
	{"WG002", "critical", "Hidden process",
		"The kernel reports a live process that is missing from, or masked in, the /proc listing used by ps/top: a rootkit or mount-masking is hiding it."},
	{"WG003", "high", "Process outlived its install script",
		"A process started by an npm lifecycle script was still running after the script exited (daemonised implant, miner, beacon)."},
	{"WG004", "high", "Process evades runner cleanup",
		"A process started during the job has no or a different RUNNER_TRACKING_ID, so the GitHub runner will not kill it at job end; on self-hosted runners it survives into later jobs."},
	{"WG005", "high", "Persistence file changed",
		"Shell rc files, ld.so.preload, cron, systemd units, sudoers, ~/.npmrc, SSH authorized_keys or git hooks were created or modified."},
	{"WG006", "high", "Runner binary modified",
		"A file next to the Runner.Worker/Runner.Listener executable changed during the job."},
	{"WG007", "medium", "Install script could read secrets",
		"An npm lifecycle script ran with credentials in its environment. Run through 'wormpath guard npm' (scrubbing on) or move installs to a job without secrets."},
	{"WG008", "medium", "New long-running process after job steps",
		"A process started during the job is still alive at check time and is not part of the runner or the current step."},
	{"WG010", "high", "Install script attempted a privileged operation (blocked)",
		"Inside the guard sandbox (no_new_privs + seccomp) the script tried to load eBPF, load a kernel module, change mounts, read another process' memory or gain root with sudo. The attempt was refused; the package is very likely malicious."},
	{"WG009", "low", "Kernel allows root to load eBPF freely",
		"Kernel lockdown is off. On runners with passwordless sudo, any install script can load eBPF programs."},
}
