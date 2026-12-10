// Command reachable shows what an attacker could reach from the place it
// runs: a pod, a container or a VM. It is read-only by design.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
	"github.com/rsk0-app/reachable/internal/checks"
	"github.com/rsk0-app/reachable/internal/report"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `reachable — what can an attacker reach from here?

Usage:
  reachable [flags]            run all checks (same as "reachable scan")
  reachable scan [flags]
  reachable list [--format md] list available checks (md: the catalog in docs/checks.md)
  reachable version

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "scan"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "version":
		fmt.Fprintln(stdout, "reachable", version)
		return 0
	case "list":
		return list(args, stdout, stderr)
	case "scan":
		return scan(args, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return 64
	}
}

func list(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or md (the check catalog, docs/checks.md)")
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "list takes no arguments, got %q\n", fs.Args())
		return 64
	}
	switch *format {
	case "text":
		for _, c := range checks.All() {
			sev := ""
			if d, ok := checks.DocFor(c.ID()); ok {
				sev = d.SeverityRange()
			}
			fmt.Fprintf(stdout, "%-28s %-11s %-18s %s\n", c.ID(), c.Category(), sev, c.Title())
		}
	case "md":
		if err := checks.WriteCatalogMarkdown(stdout, checks.All()); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	default:
		fmt.Fprintf(stderr, "unknown list format %q (want text or md)\n", *format)
		return 64
	}
	return 0
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }

	format := fs.String("format", "", "output format: text, md or json (default: text on a terminal, md otherwise)")
	out := fs.String("out", "", "write the report to this file instead of stdout")
	timeout := fs.Duration("timeout", 2*time.Second, "timeout for a single network operation")
	noNetwork := fs.Bool("no-network", false, "skip every check that sends packets")
	targets := fs.String("targets", "", "extra host:port targets to probe, comma-separated")
	only := fs.String("only", "", "run only these checks (IDs or prefixes, comma-separated)")
	skip := fs.String("skip", "", "skip these checks (IDs or prefixes, comma-separated)")
	expectDeny := fs.String("expect-deny", "", "host:port targets that must be unreachable; each that connects is a high finding, comma-separated")
	scanCIDR := fs.String("scan-cidr", "", "opt-in: probe every host in these CIDRs (at most 1024 addresses in total, e.g. one /22) on known service ports, comma-separated")
	ports := fs.String("ports", "", "extra TCP ports to probe on --scan-cidr hosts, comma-separated")
	maxDuration := fs.Duration("max-duration", defaultMaxDuration, "stop the whole scan after this long; unfinished checks are reported as errors (0 = no limit; default 16m with --scan-cidr)")
	concurrency := fs.Int("concurrency", check.DefaultConcurrency, "maximum parallel network probes (1-256)")
	baseline := fs.String("baseline", "", "previous JSON report: mark findings as new / unchanged / fixed")
	failOnNew := fs.String("fail-on-new", "", "with --baseline: exit 2 if a NEW finding is at or above this severity")
	fix := fs.Bool("fix", false, "add a \"How to close this\" section with ready-to-apply snippets (securityContext patch, NetworkPolicies, kubelet config); never applied")
	failOn := fs.String("fail-on", "", "exit 2 if any finding is at or above this severity (info|low|medium|high|critical)")
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "scan: unexpected argument %q (flags go before it; lists are comma-separated)\n", fs.Arg(0))
		return 64
	}

	var threshold check.Severity
	if *failOn != "" {
		s, err := check.ParseSeverity(*failOn)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 64
		}
		threshold = s
	}
	denies := splitList(*expectDeny)
	for _, d := range denies {
		if _, err := checks.ParseExpectDeny(d); err != nil {
			fmt.Fprintln(stderr, err)
			return 64
		}
	}
	extraTargets := splitList(*targets)
	for i, t := range extraTargets {
		n, err := checks.ParseTarget(t)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 64
		}
		extraTargets[i] = n
	}
	cidrs := splitList(*scanCIDR)
	if _, err := checks.ParseScanCIDRs(cidrs); err != nil {
		fmt.Fprintln(stderr, err)
		return 64
	}
	scanPorts, err := checks.ParsePorts(*ports)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 64
	}
	if len(scanPorts) > 0 && len(cidrs) == 0 {
		fmt.Fprintln(stderr, "--ports only applies to --scan-cidr")
		return 64
	}
	var newThreshold check.Severity
	if *failOnNew != "" {
		if *baseline == "" {
			fmt.Fprintln(stderr, "--fail-on-new needs --baseline")
			return 64
		}
		s, err := check.ParseSeverity(*failOnNew)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 64
		}
		newThreshold = s
	}
	var base *report.Report
	if *baseline != "" {
		b, err := report.LoadBaseline(*baseline)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 64
		}
		base = b
	}
	if *timeout <= 0 {
		// A zero or negative timeout expires every probe at once, which
		// would look like a clean "nothing reachable" report.
		fmt.Fprintln(stderr, "--timeout must be positive")
		return 64
	}
	if *maxDuration < 0 {
		fmt.Fprintln(stderr, "--max-duration must not be negative")
		return 64
	}
	if len(cidrs) > 0 && !flagSet(fs, "max-duration") {
		*maxDuration = scanMaxDuration
	}
	if *concurrency < 1 || *concurrency > 256 {
		fmt.Fprintf(stderr, "--concurrency must be between 1 and 256, got %d\n", *concurrency)
		return 64
	}
	if *format == "" {
		*format = "md"
		if *out == "" && isTerminal(stdout) {
			*format = "text"
		}
	}
	if *format != "md" && *format != "json" && *format != "text" {
		fmt.Fprintf(stderr, "unknown format %q (want text, md or json)\n", *format)
		return 64
	}

	selected, err := checks.Select(checks.All(), splitList(*only), splitList(*skip))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 64
	}

	env := check.NewEnv(*timeout)
	env.NoNetwork = *noNetwork
	env.Concurrency = *concurrency
	env.ScanCIDRs = cidrs
	env.ExpectDeny = denies
	env.ScanPorts = scanPorts
	env.Targets = extraTargets
	checks.DetectContext(env)

	// SIGTERM is what Kubernetes sends when a Job hits activeDeadlineSeconds
	// or is deleted: stop the checks and still write the partial report.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *maxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *maxDuration)
		defer cancel()
	}
	results := check.Run(ctx, env, selected)
	rep := report.New(version, env.Context, results, time.Now())
	if base != nil {
		rep.ApplyBaseline(base)
	}
	if *fix {
		rep.Fixes = report.BuildFixes(rep)
	}

	w := stdout
	var f *os.File
	if *out != "" {
		f, err = os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		w = f
	}
	switch *format {
	case "json":
		err = rep.WriteJSON(w)
	case "text":
		err = rep.WriteText(w, *out == "" && isTerminal(stdout) && colorAllowed())
	default:
		err = rep.WriteMarkdown(w)
	}
	if f != nil {
		// A failed close (full disk, network filesystem) loses the report;
		// it must not exit 0 as if it was written.
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	if *failOn != "" && rep.Summary.Total > 0 && rep.Summary.Worst >= threshold {
		return 2
	}
	if *failOnNew != "" && rep.NewAtOrAbove(newThreshold) {
		return 2
	}
	return 0
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

const (
	defaultMaxDuration = 60 * time.Second
	// An opt-in --scan-cidr may legitimately take up to its own 15 minute
	// budget, so the run-wide default grows with it.
	scanMaxDuration = 16 * time.Minute
)

// flagSet reports whether the named flag was given on the command line.
func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// isTerminal reports whether w is a character device (a TTY).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// colorAllowed honours NO_COLOR (https://no-color.org) and TERM=dumb.
func colorAllowed() bool {
	return os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}
