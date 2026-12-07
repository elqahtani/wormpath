package guard

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Environment variables understood by the guard shell.
const (
	LogEnv   = "WORMPATH_GUARD_LOG"   // JSONL file to append ScriptRun records to
	ScrubEnv = "WORMPATH_GUARD_SCRUB" // "1": remove secrets from lifecycle script environments
	AllowEnv = "WORMPATH_GUARD_ALLOW" // comma-separated variable names never scrubbed
	KillEnv  = "WORMPATH_GUARD_KILL"  // "1": kill processes that outlive their script
	TagEnv   = "WORMPATH_GUARD_TAG"   // per-script marker inherited by every child process
	ShellEnv = "WORMPATH_GUARD_SHELL" // real shell (default /bin/sh)
	// SandboxEnv "1": run scripts with no_new_privs + seccomp (Linux).
	SandboxEnv = "WORMPATH_GUARD_SANDBOX"
	// PrivilegedEnv: comma-separated package names exempt from the sandbox.
	PrivilegedEnv = "WORMPATH_GUARD_PRIVILEGED"
)

var secretName = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|API_KEY|CREDENTIAL|_AUTH|AUTH_)`)

// exactSecrets are always treated as secrets even if the pattern would miss them.
var exactSecrets = map[string]bool{
	"ACTIONS_ID_TOKEN_REQUEST_URL": true, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": true,
	"ACTIONS_RUNTIME_TOKEN": true, "ACTIONS_CACHE_URL": true, "ACTIONS_RESULTS_URL": true,
	"AWS_SECRET_ACCESS_KEY": true, "AWS_SESSION_TOKEN": true, "AWS_ACCESS_KEY_ID": true,
	"GOOGLE_APPLICATION_CREDENTIALS": true, "AZURE_CLIENT_SECRET": true,
	"NPM_TOKEN": true, "NODE_AUTH_TOKEN": true, "GITHUB_TOKEN": true, "GH_TOKEN": true,
	"PYPI_TOKEN": true, "TWINE_PASSWORD": true,
}

// notSecrets are names that match the pattern but are harmless and often needed.
var notSecrets = map[string]bool{
	"npm_config_cache": true, "GPG_TTY": true, "SSH_AUTH_SOCK": true,
}

// IsSecretName reports whether an environment variable name looks like a credential.
func IsSecretName(name string) bool {
	if notSecrets[name] {
		return false
	}
	return exactSecrets[name] || secretName.MatchString(name)
}

// IsShellInvocation reports whether argv looks like npm calling its script shell: `<shell> -c <cmd>`.
func IsShellInvocation(args []string) bool {
	return len(args) >= 2 && args[0] == "-c"
}

// RunShell executes one lifecycle script on behalf of npm and records what it did.
// It always returns the script's exit code; guard errors never break the install.
func RunShell(args []string) int {
	cmdline := args[1]
	logPath := os.Getenv(LogEnv)
	realShell := os.Getenv(ShellEnv)
	if realShell == "" {
		realShell = "/bin/sh"
	}
	run := ScriptRun{
		Package: os.Getenv("npm_package_name"), Version: os.Getenv("npm_package_version"),
		Event: os.Getenv("npm_lifecycle_event"), Command: cmdline,
		Scrubbed: os.Getenv(ScrubEnv) == "1",
	}
	run.Dir, _ = os.Getwd()
	if run.Package == "" {
		run.Package = "(unknown)"
	}

	allowed := map[string]bool{}
	for _, a := range strings.Split(os.Getenv(AllowEnv), ",") {
		if a = strings.TrimSpace(a); a != "" {
			allowed[a] = true
		}
	}
	tag := randomTag()
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if IsSecretName(name) && !allowed[name] {
			run.SecretsSeen = append(run.SecretsSeen, name)
			if run.Scrubbed {
				continue
			}
		}
		env = append(env, kv)
	}
	sort.Strings(run.SecretsSeen)
	env = append(env, TagEnv+"="+tag)

	watch := persistencePaths(true)
	before := collectFiles(watch)
	run.StartBootNS = BootNS()

	cmd := exec.Command(realShell, args...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	var sb *sandbox
	privileged := map[string]bool{}
	for _, p := range strings.Split(os.Getenv(PrivilegedEnv), ",") {
		privileged[strings.TrimSpace(p)] = true
	}
	switch {
	case os.Getenv(SandboxEnv) != "1":
		run.Sandbox = "off"
	case !sandboxSupported():
		run.Sandbox = "off: unsupported platform"
	case privileged[run.Package]:
		run.Sandbox = "off: package allowed privileged operations"
	default:
		self, err := os.Executable()
		if err == nil {
			sb, err = prepareSandbox(cmd, self)
		}
		if err != nil {
			run.Sandbox = "off: " + err.Error()
			sb = nil
		}
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	code := 0
	if err := cmd.Start(); err != nil {
		os.Stderr.WriteString("wormpath guard: cannot start " + realShell + ": " + err.Error() + "\n")
		return 127
	}
	if sb != nil {
		sb.start(cmd.ExtraFiles[len(cmd.ExtraFiles)-1])
		run.Sandbox = sb.mode
	}
	go func() {
		for s := range sigs {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(s)
			}
		}
	}()
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
			if code < 0 {
				code = 1
			}
		} else {
			code = 1
		}
	}
	signal.Stop(sigs)
	run.ExitCode = code

	// Give daemonising children a moment to detach, then look for anything still
	// carrying this script's tag.
	time.Sleep(150 * time.Millisecond)
	run.EndBootNS = BootNS()
	for _, p := range listProcs() {
		if p.GuardTag == tag {
			run.Survivors = append(run.Survivors, p)
		}
	}
	if len(run.Survivors) > 0 && os.Getenv(KillEnv) == "1" {
		for _, p := range run.Survivors {
			_ = syscall.Kill(p.PID, syscall.SIGKILL)
		}
		run.Killed = true
	}
	run.FileChanges = diffFiles(before, collectFiles(watch))
	if sb != nil {
		run.Attempts = sb.finish()
	}

	if logPath != "" {
		_ = appendJSONL(logPath, run)
	}
	return code
}

func randomTag() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func appendJSONL(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err == nil {
		defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}
	_, err = f.Write(append(b, '\n'))
	return err
}

// ReadScriptLog loads ScriptRun records from a guard log.
func ReadScriptLog(path string) ([]ScriptRun, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []ScriptRun
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		var r ScriptRun
		if json.Unmarshal([]byte(ln), &r) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}
