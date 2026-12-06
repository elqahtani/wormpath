package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/elqahtani/wormpath/internal/guard"
)

const guardUsage = `wormpath guard - watch what dependency code actually does

  wormpath guard npm [--log f] [--no-scrub] [--kill] [--no-sandbox] [--allow-privileged pkgs] -- <npm args>
        run npm with every lifecycle script routed through the guard: per-package attribution,
        secret scrubbing, and (Linux) a no_new_privs + seccomp sandbox that refuses sudo, eBPF,
        kernel modules, mounts and reading other processes, reporting every attempt
  wormpath guard snapshot [--out f] [--no-hidden-scan]
        record runner state at job start (run with sudo on CI to see BPF programs)
  wormpath guard check --baseline f [--scripts log] [--format text|json] [--out f] [--fail-on sev]
        compare with the baseline: new eBPF programs, hidden processes, processes that
        evade runner cleanup, persistence and runner-binary changes
  wormpath guard rules
`

func cmdGuard(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, guardUsage)
		return 2, nil
	}
	switch args[0] {
	case "npm":
		return guardNpm(args[1:])
	case "snapshot":
		fs := flag.NewFlagSet("guard snapshot", flag.ExitOnError)
		out := fs.String("out", "wormpath-baseline.json", "output file")
		noHidden := fs.Bool("no-hidden-scan", false, "skip the kill(0) sweep over all PIDs")
		_ = fs.Parse(args[1:])
		s := guard.Take(guard.Options{SkipHiddenScan: *noHidden})
		if err := writeJSON(*out, s); err != nil {
			return 1, err
		}
		fmt.Fprintf(os.Stderr, "baseline: %d BPF programs, %d processes, %d hidden, %d watched files -> %s\n",
			len(s.BPF), len(s.Procs), len(s.Hidden), len(s.Files), *out)
		if s.BPFErr != "" {
			fmt.Fprintln(os.Stderr, "warning:", s.BPFErr)
		}
		for _, w := range s.Warnings {
			fmt.Fprintln(os.Stderr, "warning:", w)
		}
		return 0, nil
	case "check":
		return guardCheck(args[1:])
	case "rules":
		for _, r := range guard.Rules {
			fmt.Printf("%s  %-8s %s\n       %s\n\n", r.ID, r.Severity, r.Title, r.Help)
		}
		return 0, nil
	}
	fmt.Fprint(os.Stderr, guardUsage)
	return 2, nil
}

func guardCheck(args []string) (int, error) {
	fs := flag.NewFlagSet("guard check", flag.ExitOnError)
	base := fs.String("baseline", "wormpath-baseline.json", "baseline from 'guard snapshot'")
	scripts := fs.String("scripts", "", "lifecycle-script log from 'guard npm' (JSONL)")
	format := fs.String("format", "text", "text | json")
	out := fs.String("out", "", "also write the JSON report here")
	failOn := fs.String("fail-on", "high", "exit 3 when a finding has at least this severity (none to disable)")
	noHidden := fs.Bool("no-hidden-scan", false, "skip the kill(0) sweep over all PIDs")
	noColor := fs.Bool("no-color", false, "disable colours")
	_ = fs.Parse(args)

	var b guard.Snapshot
	raw, err := os.ReadFile(*base)
	if err != nil {
		return 1, fmt.Errorf("read baseline: %w", err)
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return 1, fmt.Errorf("parse baseline: %w", err)
	}
	var runs []guard.ScriptRun
	if *scripts != "" {
		if runs, err = guard.ReadScriptLog(*scripts); err != nil && !os.IsNotExist(err) {
			return 1, err
		}
	}
	cur := guard.Take(guard.Options{SkipHiddenScan: *noHidden})
	findings := guard.Check(guard.CheckInput{Baseline: &b, Current: cur, Scripts: runs, SelfPID: os.Getpid()})
	rep := &guard.Report{Host: cur.Host, Platform: cur.Platform, Kernel: cur.Kernel, Scripts: runs,
		Findings: findings, Warnings: append(append([]string{}, cur.Warnings...), bpfWarn(cur)...),
		Baseline: b.Taken.String(), CheckedAt: cur.Taken.String()}
	if *out != "" {
		if err := writeJSON(*out, rep); err != nil {
			return 1, err
		}
	}
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		guard.WriteText(os.Stdout, rep, !*noColor && isTerminal(os.Stdout))
	}
	if *failOn != "none" && guard.Worst(findings) != "" &&
		guard.SeverityRank[guard.Worst(findings)] >= guard.SeverityRank[*failOn] {
		return 3, nil
	}
	return 0, nil
}

func bpfWarn(s *guard.Snapshot) []string {
	if s.BPFErr != "" {
		return []string{s.BPFErr}
	}
	return nil
}

func guardNpm(args []string) (int, error) {
	fs := flag.NewFlagSet("guard npm", flag.ExitOnError)
	logPath := fs.String("log", "wormpath-guard.jsonl", "where lifecycle-script records are appended")
	noScrub := fs.Bool("no-scrub", false, "do not remove secrets from lifecycle script environments")
	kill := fs.Bool("kill", false, "kill processes that outlive their lifecycle script")
	allow := fs.String("allow-env", "", "comma-separated secret-looking variables to keep")
	npmBin := fs.String("npm", "npm", "npm executable")
	noSandbox := fs.Bool("no-sandbox", false, "do not confine scripts with no_new_privs + seccomp (Linux)")
	privileged := fs.String("allow-privileged", "", "comma-separated packages exempt from the sandbox")
	_ = fs.Parse(args)
	self, err := os.Executable()
	if err != nil {
		return 1, err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return 1, err
	}
	logAbs, _ := filepath.Abs(*logPath)
	before, _ := guard.ReadScriptLog(logAbs)

	npmArgs := append(append([]string{}, fs.Args()...), "--script-shell="+self)
	cmd := exec.Command(*npmBin, npmArgs...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), guard.LogEnv+"="+logAbs, guard.AllowEnv+"="+*allow)
	if !*noScrub {
		cmd.Env = append(cmd.Env, guard.ScrubEnv+"=1")
	}
	if !*noSandbox {
		cmd.Env = append(cmd.Env, guard.SandboxEnv+"=1")
	}
	if *privileged != "" {
		cmd.Env = append(cmd.Env, guard.PrivilegedEnv+"="+*privileged)
	}
	if *kill {
		cmd.Env = append(cmd.Env, guard.KillEnv+"=1")
	}
	code := 0
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			return 1, err
		}
	}
	after, _ := guard.ReadScriptLog(logAbs)
	if len(after) >= len(before) {
		guard.WriteScriptsSummary(os.Stderr, after[len(before):])
	}
	fmt.Fprintf(os.Stderr, "log: %s\n", logAbs)
	return code, nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
