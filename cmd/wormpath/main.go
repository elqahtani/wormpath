// Command wormpath maps how a compromised dependency could propagate through your CI/CD
// pipelines and package registries, before the next Shai-Hulud does it for you.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/elqahtani/wormpath/internal/analyze"
	"github.com/elqahtani/wormpath/internal/collect"
	"github.com/elqahtani/wormpath/internal/drill"
	"github.com/elqahtani/wormpath/internal/fix"
	"github.com/elqahtani/wormpath/internal/guard"
	"github.com/elqahtani/wormpath/internal/manifest"
	"github.com/elqahtani/wormpath/internal/model"
	"github.com/elqahtani/wormpath/internal/report"
)

const usage = `WormPath - map and prove supply-chain worm propagation paths

Usage:
  wormpath scan [flags] <path>...        analyse repos (a repo dir, or a dir of repos)
  wormpath fix [--write] <path>...       apply safe hardening edits to workflows
  wormpath drill init [--out dir]        generate safe canary packages (npm + PyPI)
  wormpath drill report <log>...         summarise canary output from CI logs
  wormpath collect github --org <org> | --repo <owner/name> [--out dir] [--limit n]
  wormpath guard npm|snapshot|check      watch install scripts and CI runners at runtime
  wormpath rules                         list checks
  wormpath version

Run 'wormpath <command> -h' for flags.
`

func main() {
	// npm calls its script shell as `<shell> -c <command>`: act as the guard shell.
	if len(os.Args) > 1 && os.Args[1] == guard.SandboxArg {
		os.Exit(guard.SandboxExec(os.Args[2:]))
	}
	if guard.IsShellInvocation(os.Args[1:]) {
		os.Exit(guard.RunShell(os.Args[1:]))
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	code := 0
	switch os.Args[1] {
	case "scan":
		code, err = cmdScan(os.Args[2:])
	case "fix":
		err = cmdFix(os.Args[2:])
	case "drill":
		err = cmdDrill(os.Args[2:])
	case "collect":
		err = cmdCollect(os.Args[2:])
	case "guard":
		code, err = cmdGuard(os.Args[2:])
	case "rules":
		for _, r := range analyze.Rules {
			fmt.Printf("%s  %s\n       %s\n       fix: %s\n\n", r.ID, r.Title, r.Help, r.Fix)
		}
	case "version", "--version", "-v":
		fmt.Println("wormpath", report.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func isRepo(dir string) bool {
	for _, f := range []string{".github", ".git", "package.json", "pyproject.toml", "requirements.txt"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			return true
		}
	}
	return false
}

// loadRepos expands each path into repositories: a path is a repo itself, or a directory of repos.
func loadRepos(paths []string) ([]*model.Repo, []string, error) {
	var repos []*model.Repo
	var warns []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, nil, err
		}
		if !st.IsDir() {
			return nil, nil, fmt.Errorf("%s is not a directory", p)
		}
		abs, _ := filepath.Abs(p)
		if isRepo(abs) {
			r, w := manifest.LoadRepo(filepath.Base(abs), abs)
			repos, warns = append(repos, r), append(warns, w...)
			continue
		}
		ents, _ := os.ReadDir(abs)
		for _, e := range ents {
			sub := filepath.Join(abs, e.Name())
			if e.IsDir() && isRepo(sub) {
				r, w := manifest.LoadRepo(e.Name(), sub)
				repos, warns = append(repos, r), append(warns, w...)
			}
		}
	}
	sort.Slice(repos, func(i, j int) bool { return repos[i].Name < repos[j].Name })
	if len(repos) == 0 {
		return nil, warns, fmt.Errorf("no repositories found under %s", strings.Join(paths, ", "))
	}
	return repos, warns, nil
}

func cmdScan(args []string) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	format := fs.String("format", "text", "output format: text | json | sarif | html")
	out := fs.String("out", "", "write report to file instead of stdout")
	failOn := fs.String("fail-on", "none", "exit 3 if a finding at or above this severity exists: critical | high | medium | low | none")
	noColor := fs.Bool("no-color", false, "disable ANSI colours")
	verbose := fs.Bool("verbose", false, "show all paths, low-severity findings and fix guidance")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: wormpath scan [flags] <path>...")
		fs.PrintDefaults()
	}
	_ = fs.Parse(reorder(args, map[string]bool{"no-color": true, "verbose": true}))
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	repos, warns, err := loadRepos(paths)
	if err != nil {
		return 0, err
	}
	res := report.Build(repos, warns)

	var w io.Writer = os.Stdout
	toFile := *out != ""
	if toFile {
		f, err := os.Create(*out)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "text":
		color := !*noColor && !toFile && isTTY() && os.Getenv("NO_COLOR") == ""
		report.Text(w, res, color, *verbose)
	case "json":
		err = report.JSON(w, res)
	case "sarif":
		err = report.SARIF(w, res)
	case "html":
		err = report.HTML(w, res)
	default:
		return 0, fmt.Errorf("unknown format %q", *format)
	}
	if err != nil {
		return 0, err
	}
	if toFile {
		fmt.Fprintf(os.Stderr, "wrote %s (%d findings, worm readiness %d/100)\n", *out, len(res.Findings), res.Summary.ReadinessScore)
	}
	if *failOn != "none" {
		limit := analyze.SevRank(*failOn)
		for _, f := range res.Findings {
			if analyze.SevRank(f.Severity) <= limit {
				return 3, nil
			}
		}
	}
	return 0, nil
}

// reorder moves flags after positional args to the front so `scan ./dir --format json` works.
func reorder(args []string, boolFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && !boolFlags[name] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func isTTY() bool {
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func cmdFix(args []string) error {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	write := fs.Bool("write", false, "write changes to disk (default: dry run, print what would change)")
	_ = fs.Parse(reorder(args, map[string]bool{"write": true}))
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	repos, _, err := loadRepos(paths)
	if err != nil {
		return err
	}
	changes, err := fix.Run(repos, *write)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		fmt.Println("No automatic fixes applicable.")
		return nil
	}
	for _, c := range changes {
		fmt.Printf("%s/%s:%d  %s\n", c.Repo, c.File, c.Line, c.Description)
	}
	if !*write {
		fmt.Printf("\n%d change(s) proposed. Re-run with --write to apply.\n", len(changes))
	} else {
		fmt.Printf("\n%d change(s) written. Review with git diff, then re-run `wormpath scan`.\n", len(changes))
	}
	fmt.Println("Not automated (needs a human): splitting install and publish into separate jobs, moving to trusted publishing.")
	return nil
}

func cmdDrill(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: wormpath drill init [--out dir] | wormpath drill report <log>...")
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("drill init", flag.ExitOnError)
		out := fs.String("out", "wormpath-canary", "output directory")
		_ = fs.Parse(args[1:])
		files, err := drill.Init(*out)
		if err != nil {
			return err
		}
		for _, f := range files {
			fmt.Println("created", f)
		}
		fmt.Printf("\nNext: follow %s/README.md to add the canary to a test branch of a repo you own.\n", *out)
		return nil
	case "report":
		if len(args) < 2 {
			return fmt.Errorf("usage: wormpath drill report <log>...")
		}
		return drill.Report(os.Stdout, args[1:])
	}
	return fmt.Errorf("unknown drill subcommand %q", args[0])
}

func cmdCollect(args []string) error {
	if len(args) == 0 || args[0] != "github" {
		return fmt.Errorf("usage: wormpath collect github --org <org> | --repo <owner/name> [--out dir] [--limit n]")
	}
	fs := flag.NewFlagSet("collect github", flag.ExitOnError)
	org := fs.String("org", "", "GitHub organisation or user to collect")
	repo := fs.String("repo", "", "single repository owner/name (repeatable via comma)")
	out := fs.String("out", "corpus", "output directory")
	limit := fs.Int("limit", 100, "maximum repositories to collect for --org")
	_ = fs.Parse(args[1:])
	opts := collect.Options{Org: *org, Out: *out, Limit: *limit}
	if *repo != "" {
		opts.Repos = strings.Split(*repo, ",")
	}
	if opts.Org == "" && len(opts.Repos) == 0 {
		return fmt.Errorf("--org or --repo is required")
	}
	n, err := collect.GitHub(opts, os.Stderr)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "collected %d repositories into %s; run: wormpath scan %s\n", n, *out, *out)
	return nil
}
