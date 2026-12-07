package guard

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// CheckInput bundles what Check compares.
type CheckInput struct {
	Baseline *Snapshot
	Current  *Snapshot
	Scripts  []ScriptRun
	SelfPID  int // processes that are ancestors of this PID belong to the current step
}

// Check derives findings from a baseline, the current state and the lifecycle-script log.
func Check(in CheckInput) []Finding {
	var out []Finding
	b, c := in.Baseline, in.Current

	// WG001: new BPF programs, attributed to the script running when they were loaded.
	if b != nil && c != nil && c.BPFErr == "" && b.BPFErr == "" {
		known := map[uint32]bool{}
		for _, p := range b.BPF {
			known[p.ID] = true
		}
		for _, p := range c.BPF {
			if known[p.ID] {
				continue
			}
			f := Finding{Rule: "WG001", Severity: "critical", Title: "New eBPF program loaded during the job",
				Detail: fmt.Sprintf("program #%d %q (%s, tag %s) was not loaded at baseline", p.ID, p.Name, p.Type, p.Tag)}
			if p.UID >= 0 {
				f.Evidence = append(f.Evidence, fmt.Sprintf("loaded by uid %d", p.UID))
			}
			if s := scriptAt(in.Scripts, p.LoadBootNS); s != nil {
				f.Package = s.Label()
				f.Detail += ", loaded while " + s.Label() + " was running"
				f.Evidence = append(f.Evidence, "script: "+trim(s.Command, 120))
			} else {
				if p.LoadBootNS > 0 && b.BootNS > 0 && c.BootNS > 0 {
					f.Evidence = append(f.Evidence, fmt.Sprintf("loaded %.1fs after baseline, outside any recorded install script",
						float64(p.LoadBootNS-b.BootNS)/1e9))
				}
				if looksLikeSystemd(p) {
					// systemd attaches these when a unit with IPAddressDeny=, DeviceAllow=, RestrictFileSystems=
					// etc. starts. Names can be copied, so only programs outside every install script are downgraded.
					f.Severity = "low"
					f.Title = "New eBPF program loaded during the job (systemd unit sandboxing)"
					f.Evidence = append(f.Evidence, "name and type match systemd's cgroup/LSM programs")
				}
			}
			out = append(out, f)
		}
	}

	// WG002: hidden processes now (and not already hidden at baseline).
	if c != nil {
		prev := map[int]bool{}
		if b != nil {
			for _, h := range b.Hidden {
				prev[h.PID] = true
			}
		}
		for _, h := range c.Hidden {
			if prev[h.PID] {
				continue
			}
			label := fmt.Sprintf("pid %d", h.PID)
			if h.Comm != "" {
				label += " (" + h.Comm + ")"
			}
			out = append(out, Finding{Rule: "WG002", Severity: "critical", Title: "Hidden process",
				Detail: label + ": " + h.How})
		}
	}

	// WG003 / WG007 / WG005 (per script)
	for _, s := range in.Scripts {
		if len(s.Survivors) > 0 {
			var ev []string
			for _, p := range s.Survivors {
				ev = append(ev, fmt.Sprintf("pid %d %s: %s", p.PID, p.Comm, trim(p.Cmdline, 100)))
			}
			act := "still running"
			if s.Killed {
				act = "killed by the guard"
			}
			out = append(out, Finding{Rule: "WG003", Severity: "high", Title: "Process outlived its install script",
				Package: s.Label(), Detail: fmt.Sprintf("%d process(es) started by %s were %s after it exited", len(s.Survivors), s.Label(), act),
				Evidence: ev})
		}
		if len(s.SecretsSeen) > 0 {
			state := "were visible to it"
			sev := "medium"
			if s.Scrubbed {
				state = "were removed from its environment (scrubbed)"
				sev = "info"
			}
			out = append(out, Finding{Rule: "WG007", Severity: sev, Title: "Install script could read secrets",
				Package: s.Label(), Detail: fmt.Sprintf("%s: %s %s", s.Label(), strings.Join(s.SecretsSeen, ", "), state)})
		}
		for _, a := range s.Attempts {
			out = append(out, Finding{Rule: "WG010", Severity: "high", Title: "Install script attempted a privileged operation (blocked)",
				Package: s.Label(), Detail: fmt.Sprintf("%s %s", s.Label(), a.Detail),
				Evidence: []string{fmt.Sprintf("pid %d %s: %s → %s%s", a.PID, a.Comm, a.Syscall, a.Action, a.Times())}})
		}
		for _, fc := range s.FileChanges {
			out = append(out, Finding{Rule: "WG005", Severity: "high", Title: "Persistence file changed",
				Package: s.Label(), Detail: fmt.Sprintf("%s was %s by %s", fc.Path, fc.Change, s.Label())})
		}
	}

	if b != nil && c != nil {
		// WG005 (job level, excluding paths already attributed to a script) / WG006
		attributed := map[string]bool{}
		for _, s := range in.Scripts {
			for _, fc := range s.FileChanges {
				attributed[fc.Path] = true
			}
		}
		for _, fc := range diffFiles(b.Files, c.Files) {
			if attributed[fc.Path] {
				continue
			}
			if isRunnerFile(fc.Path) {
				out = append(out, Finding{Rule: "WG006", Severity: "high", Title: "Runner binary modified",
					Detail: fmt.Sprintf("%s was %s during the job", fc.Path, fc.Change)})
				continue
			}
			out = append(out, Finding{Rule: "WG005", Severity: "high", Title: "Persistence file changed",
				Detail: fmt.Sprintf("%s was %s during the job", fc.Path, fc.Change)})
		}

		// WG004 / WG008: processes started since baseline that are still alive.
		known := map[[2]uint64]bool{}
		for _, p := range b.Procs {
			known[p.Key()] = true
		}
		ancestors := ancestorSet(c.Procs, in.SelfPID)
		jobTracking := os.Getenv("RUNNER_TRACKING_ID")
		for _, p := range c.Procs {
			if known[p.Key()] || ancestors[p.PID] || isKernelThread(p) || p.PID == in.SelfPID {
				continue
			}
			label := fmt.Sprintf("pid %d %s: %s", p.PID, p.Comm, trim(p.Cmdline, 100))
			if jobTracking != "" && p.JobEnv && p.RunnerTracking != "?" && p.RunnerTracking != jobTracking {
				tid := p.RunnerTracking
				if tid == "" {
					tid = "<missing>"
				}
				out = append(out, Finding{Rule: "WG004", Severity: "high", Title: "Process evades runner cleanup",
					Detail: label, Evidence: []string{"RUNNER_TRACKING_ID=" + tid + " (job uses " + jobTracking + ")"}})
				continue
			}
			if p.GuardTag != "" {
				continue // already reported per script (WG003)
			}
			out = append(out, Finding{Rule: "WG008", Severity: "medium", Title: "New long-running process after job steps",
				Detail: label})
		}

		// WG009
		if c.Platform == "linux" && (c.Lockdown == "" || c.Lockdown == "none") {
			out = append(out, Finding{Rule: "WG009", Severity: "low", Title: "Kernel allows root to load eBPF freely",
				Detail: fmt.Sprintf("kernel lockdown=%q, unprivileged_bpf_disabled=%q", c.Lockdown, c.UnprivBPF)})
		}
	}

	sort.SliceStable(out, func(i, j int) bool { return SeverityRank[out[i].Severity] > SeverityRank[out[j].Severity] })
	return out
}

func scriptAt(scripts []ScriptRun, t int64) *ScriptRun {
	if t <= 0 {
		return nil
	}
	for i := range scripts {
		s := &scripts[i]
		if t >= s.StartBootNS && t <= s.EndBootNS {
			return s
		}
	}
	return nil
}

func ancestorSet(procs []Proc, pid int) map[int]bool {
	parent := map[int]int{}
	for _, p := range procs {
		parent[p.PID] = p.PPID
	}
	out := map[int]bool{}
	for cur := pid; cur > 1 && !out[cur]; cur = parent[cur] {
		out[cur] = true
	}
	return out
}

// looksLikeSystemd: cgroup/LSM programs systemd loads for unit sandboxing (sd_fw_ingress,
// sd_fw_egress, sd_devices, sd_bind4, sd_restrictif_i, restrict_filesy...).
func looksLikeSystemd(p BPFProg) bool {
	named := strings.HasPrefix(p.Name, "sd_") || strings.HasPrefix(p.Name, "restrict_")
	typed := strings.HasPrefix(p.Type, "CGroup") || p.Type == "LSM"
	return named && typed
}

// isKernelThread: kernel threads have no exe and are children of kthreadd (pid 2).
func isKernelThread(p Proc) bool { return p.PID == 2 || p.PPID == 2 }

func isRunnerFile(path string) bool {
	return strings.Contains(path, "/Runner.") || strings.Contains(path, "/runners/") || strings.Contains(path, "actions-runner")
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// Worst returns the highest severity among findings ("" if none).
func Worst(fs []Finding) string {
	w := ""
	for _, f := range fs {
		if w == "" || SeverityRank[f.Severity] > SeverityRank[w] {
			w = f.Severity
		}
	}
	return w
}
