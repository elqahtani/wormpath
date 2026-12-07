package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rules(fs []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[f.Rule]++
	}
	return out
}

func TestSecretNames(t *testing.T) {
	for _, n := range []string{"NPM_TOKEN", "NODE_AUTH_TOKEN", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY",
		"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_RUNTIME_TOKEN", "MY_API_KEY", "DB_PASSWORD", "npm_config__auth"} {
		if !IsSecretName(n) {
			t.Errorf("%s should be a secret", n)
		}
	}
	for _, n := range []string{"PATH", "HOME", "npm_package_name", "NODE_ENV", "CI", "GITHUB_WORKSPACE", "SSH_AUTH_SOCK"} {
		if IsSecretName(n) {
			t.Errorf("%s should not be a secret", n)
		}
	}
}

func TestShellInvocation(t *testing.T) {
	if !IsShellInvocation([]string{"-c", "echo hi"}) || IsShellInvocation([]string{"guard", "npm"}) || IsShellInvocation(nil) {
		t.Fatal("shell invocation detection is wrong")
	}
}

func TestDiffFiles(t *testing.T) {
	b := map[string]FileState{"/a": {Exists: true, Size: 1, Hash: "x"}, "/b": {Exists: true, Size: 1, Hash: "y"}, "/c": {}}
	a := map[string]FileState{"/a": {Exists: true, Size: 1, Hash: "x"}, "/b": {Exists: true, Size: 2, Hash: "z"},
		"/c": {Exists: true, Size: 1, Hash: "n"}, "/d": {Exists: true}}
	got := diffFiles(b, a)
	want := "/b modified,/c created,/d created"
	var s []string
	for _, g := range got {
		s = append(s, g.Path+" "+g.Change)
	}
	if strings.Join(s, ",") != want {
		t.Fatalf("got %v want %s", s, want)
	}
}

func TestCheckAttributesBPFToScript(t *testing.T) {
	base := &Snapshot{Platform: "linux", Lockdown: "integrity", BootNS: 1000,
		BPF: []BPFProg{{ID: 1, Name: "systemd"}}}
	cur := &Snapshot{Platform: "linux", Lockdown: "integrity", BootNS: 9000,
		BPF: []BPFProg{{ID: 1, Name: "systemd"}, {ID: 7, Name: "lab_implant", LoadBootNS: 5000, UID: 0},
			{ID: 8, Name: "later", LoadBootNS: 8000, UID: 0},
			{ID: 9, Name: "sd_fw_egress", Type: "CGroupSKB", LoadBootNS: 8500, UID: 0},
			{ID: 10, Name: "sd_fw_ingress", Type: "CGroupSKB", LoadBootNS: 5500, UID: 0}}}
	scripts := []ScriptRun{{Package: "evil", Version: "1.0.0", Event: "preinstall", StartBootNS: 4000, EndBootNS: 6000}}
	fs := Check(CheckInput{Baseline: base, Current: cur, Scripts: scripts})
	var hit, other *Finding
	for i := range fs {
		if fs[i].Rule == "WG001" && strings.Contains(fs[i].Detail, "lab_implant") {
			hit = &fs[i]
		}
		if fs[i].Rule == "WG001" && strings.Contains(fs[i].Detail, "later") {
			other = &fs[i]
		}
	}
	if hit == nil || hit.Package != "evil@1.0.0 (preinstall)" {
		t.Fatalf("BPF program not attributed: %+v", fs)
	}
	if other == nil || other.Package != "" {
		t.Fatalf("program outside script windows must not be attributed: %+v", other)
	}
	for _, f := range fs {
		if f.Rule != "WG001" {
			continue
		}
		if strings.Contains(f.Detail, "sd_fw_egress") && f.Severity != "low" {
			t.Fatalf("systemd program outside install scripts should be low: %+v", f)
		}
		if strings.Contains(f.Detail, "sd_fw_ingress") && f.Severity != "critical" {
			t.Fatalf("systemd-looking program loaded during an install script must stay critical: %+v", f)
		}
	}
	if rules(fs)["WG009"] != 0 {
		t.Fatal("lockdown=integrity must not raise WG009")
	}
}

func TestCheckHiddenAndProcesses(t *testing.T) {
	t.Setenv("RUNNER_TRACKING_ID", "job_1")
	base := &Snapshot{Platform: "linux", Lockdown: "none",
		Hidden: []HiddenProc{{PID: 50, How: "old"}},
		Procs:  []Proc{{PID: 1, Comm: "init", StartTicks: 1}, {PID: 10, PPID: 1, Comm: "Runner.Worker", StartTicks: 2}}}
	cur := &Snapshot{Platform: "linux", Lockdown: "none",
		Hidden: []HiddenProc{{PID: 50, How: "old"}, {PID: 77, How: "masked"}},
		Procs: []Proc{
			{PID: 1, Comm: "init", StartTicks: 1},
			{PID: 10, PPID: 1, Comm: "Runner.Worker", StartTicks: 2},
			{PID: 20, PPID: 10, Comm: "bash", StartTicks: 9, RunnerTracking: "job_1"},           // current step (ancestor)
			{PID: 21, PPID: 20, Comm: "wormpath", StartTicks: 9, RunnerTracking: "job_1"},       // self
			{PID: 30, PPID: 1, Comm: "sleep", StartTicks: 5, RunnerTracking: "0", JobEnv: true}, // evades cleanup
			{PID: 31, PPID: 1, Comm: "gradle", StartTicks: 6, RunnerTracking: "job_1"},          // lingering but tracked
			{PID: 32, PPID: 2, Comm: "kworker/0:1", StartTicks: 7},                              // kernel thread
			{PID: 33, PPID: 1, Comm: "packagekitd", StartTicks: 8},                              // system daemon: WG008, not WG004
		}}
	fs := Check(CheckInput{Baseline: base, Current: cur, SelfPID: 21})
	r := rules(fs)
	if r["WG002"] != 1 || r["WG004"] != 1 || r["WG008"] != 2 || r["WG009"] != 1 {
		t.Fatalf("unexpected findings %v: %+v", r, fs)
	}
	if fs[0].Severity != "critical" {
		t.Fatal("findings must be sorted by severity")
	}
}

func TestCheckFilesAndScripts(t *testing.T) {
	base := &Snapshot{Files: map[string]FileState{
		"/home/u/.bashrc":                            {Exists: true, Hash: "a"},
		"/etc/ld.so.preload":                         {},
		"/home/runner/runners/2.3/bin/Runner.Worker": {Exists: true, Hash: "r"},
	}}
	cur := &Snapshot{Files: map[string]FileState{
		"/home/u/.bashrc":                            {Exists: true, Hash: "b"},
		"/etc/ld.so.preload":                         {Exists: true, Hash: "p"},
		"/home/runner/runners/2.3/bin/Runner.Worker": {Exists: true, Hash: "R"},
	}}
	scripts := []ScriptRun{{Package: "evil", Event: "postinstall", SecretsSeen: []string{"NPM_TOKEN"},
		FileChanges: []FileChange{{"/home/u/.bashrc", "modified"}},
		Survivors:   []Proc{{PID: 5, Comm: "sleep"}}}}
	fs := Check(CheckInput{Baseline: base, Current: cur, Scripts: scripts})
	r := rules(fs)
	// .bashrc once (attributed), ld.so.preload once (job level), runner binary once
	if r["WG005"] != 2 || r["WG006"] != 1 || r["WG003"] != 1 || r["WG007"] != 1 {
		t.Fatalf("unexpected findings %v: %+v", r, fs)
	}
	for _, f := range fs {
		if f.Rule == "WG007" && f.Severity != "medium" {
			t.Fatal("unscrubbed secrets should be medium")
		}
	}
}

func TestRunShellScrubsAndLogs(t *testing.T) {
	dir := t.TempDir()
	logf := filepath.Join(dir, "g.jsonl")
	envDump := filepath.Join(dir, "env.txt")
	t.Setenv(LogEnv, logf)
	t.Setenv(ScrubEnv, "1")
	t.Setenv("NPM_TOKEN", "npm_secret_value")
	t.Setenv("KEEP_ME_TOKEN", "allowed")
	t.Setenv(AllowEnv, "KEEP_ME_TOKEN")
	t.Setenv("npm_package_name", "pkg-a")
	t.Setenv("npm_package_version", "2.0.0")
	t.Setenv("npm_lifecycle_event", "postinstall")
	code := RunShell([]string{"-c", "env > " + envDump + "; exit 7"})
	if code != 7 {
		t.Fatalf("exit code not propagated: %d", code)
	}
	env, _ := os.ReadFile(envDump)
	if strings.Contains(string(env), "npm_secret_value") {
		t.Fatal("NPM_TOKEN leaked into the script")
	}
	if !strings.Contains(string(env), "KEEP_ME_TOKEN=allowed") || !strings.Contains(string(env), TagEnv+"=") {
		t.Fatal("allowed variable or tag missing")
	}
	runs, err := ReadScriptLog(logf)
	if err != nil || len(runs) != 1 {
		t.Fatalf("log: %v %v", runs, err)
	}
	r := runs[0]
	if r.Label() != "pkg-a@2.0.0 (postinstall)" || r.ExitCode != 7 || !r.Scrubbed || r.EndBootNS < r.StartBootNS {
		t.Fatalf("bad record: %+v", r)
	}
	seen := "," + strings.Join(r.SecretsSeen, ",") + ","
	if !strings.Contains(seen, ",NPM_TOKEN,") || strings.Contains(seen, ",KEEP_ME_TOKEN,") {
		t.Fatalf("secrets seen: %v", r.SecretsSeen)
	}
}
