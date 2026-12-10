// Command reachable shows what an attacker could reach from the place it
// runs: a pod, a container or a VM. It is read-only by design.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/shipnines/reachable/internal/check"
	"github.com/shipnines/reachable/internal/checks"
	"github.com/shipnines/reachable/internal/mirror"
	"github.com/shipnines/reachable/internal/notify"
	"github.com/shipnines/reachable/internal/report"
	"github.com/shipnines/reachable/internal/serve"
)

// version, commit and date are set at build time with
// -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
// Without them, commit and date come from the VCS stamp Go embeds when
// building from a git checkout.
var (
	version = "dev"
	commit  = ""
	date    = ""
)

// versionString is "reachable <version>", plus "(commit <sha>, built
// <date>)" when known.
func versionString() string {
	c, d, dirty := commit, date, false
	if info, ok := debug.ReadBuildInfo(); ok && (c == "" || d == "") {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if c == "" {
					c = s.Value
				}
			case "vcs.time":
				if d == "" {
					d = s.Value
				}
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
	}
	if len(c) > 12 {
		c = c[:12]
	}
	var extra []string
	if c != "" {
		if dirty {
			c += "-dirty"
		}
		extra = append(extra, "commit "+c)
	}
	if d != "" {
		extra = append(extra, "built "+d)
	}
	if len(extra) == 0 {
		return "reachable " + version
	}
	return "reachable " + version + " (" + strings.Join(extra, ", ") + ")"
}

const usage = `reachable — what can an attacker reach from here?

Usage:
  reachable [flags]            run all checks (same as "reachable scan")
  reachable scan [flags]
  reachable serve [flags]      rescan every --interval; serve /metrics, /report.json, /healthz
  reachable list [--format md] list available checks (md: the catalog in docs/checks.md)
  reachable merge [--format md|json] [--out FILE] REPORT.json...
                               combine JSON reports from several pods into a cluster report
  reachable explain ID         what a check or finding means, why it matters, how to fix it
  reachable job --from FILE|- [--image IMG] [--copy-env] [-- SCAN ARGS]
                               print a Job that runs reachable like a given workload (kubectl get ... -o json)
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
		fmt.Fprintln(stdout, versionString())
		return 0
	case "list":
		return list(args, stdout, stderr)
	case "explain":
		return explain(args, stdout, stderr)
	case "scan":
		return scan(args, stdout, stderr)
	case "serve":
		return serveCmd(args, stderr)
	case "merge":
		return merge(args, stdout, stderr)
	case "job":
		return mirrorJob(args, os.Stdin, stdout, stderr)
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

// scanOptions are the flags that decide what a scan does; "scan" and
// "serve" share them.
type scanOptions struct {
	timeout     *time.Duration
	noNetwork   *bool
	targets     *string
	only        *string
	skip        *string
	expectDeny  *string
	scanCIDR    *string
	ports       *string
	maxDuration *time.Duration
	concurrency *int
	settle      *time.Duration

	egressURL      *string
	egressDNS      *string
	egressIP       *string
	egressPortHost *string
}

func addScanFlags(fs *flag.FlagSet) *scanOptions {
	return &scanOptions{
		timeout:        fs.Duration("timeout", 2*time.Second, "timeout for a single network operation"),
		noNetwork:      fs.Bool("no-network", false, "skip every check that sends packets"),
		targets:        fs.String("targets", "", "extra host:port targets to probe, comma-separated"),
		only:           fs.String("only", "", "run only these checks (IDs or prefixes, comma-separated)"),
		skip:           fs.String("skip", "", "skip these checks (IDs or prefixes, comma-separated)"),
		expectDeny:     fs.String("expect-deny", "", "host:port targets that must be unreachable; each that connects is a high finding, comma-separated"),
		scanCIDR:       fs.String("scan-cidr", "", "opt-in: probe every host in these CIDRs (at most 1024 addresses in total, e.g. one /22) on known service ports, comma-separated"),
		ports:          fs.String("ports", "", "extra TCP ports to probe on --scan-cidr hosts, comma-separated"),
		maxDuration:    fs.Duration("max-duration", defaultMaxDuration, "stop the whole scan after this long; unfinished checks are reported as errors (0 = no limit; default 16m with --scan-cidr)"),
		concurrency:    fs.Int("concurrency", check.DefaultConcurrency, "maximum parallel network probes (1-256)"),
		egressURL:      fs.String("egress-url", "", "URLs fetched to test outbound HTTP(S), comma-separated (default https://example.com/,http://example.com/; empty value disables)"),
		egressDNS:      fs.String("egress-dns", "", "name resolved to test external DNS (default example.com; empty value disables)"),
		egressIP:       fs.String("egress-ip", "", "IP:port for a TLS handshake that tests egress without DNS; the certificate must be valid for the IP (default 1.1.1.1:443; empty value disables)"),
		egressPortHost: fs.String("egress-port-host", "", "host answering HTTP 2xx on every port, for exfiltration ports 22,25,53,587,8443 (default portquiz.net; empty value disables)"),
		settle:         fs.Duration("settle", defaultSettle, "inside Kubernetes, start network checks only this long after reachable starts, so the pod's NetworkPolicy is in force (0 = off; an explicit value also applies outside Kubernetes)"),
	}
}

// scanner is a validated scan configuration that can run any number of
// times.
type scanner struct {
	selected    []check.Check
	timeout     time.Duration
	noNetwork   bool
	concurrency int
	cidrs       []string
	denies      []string
	ports       []int
	targets     []string
	maxDuration time.Duration
	settle      time.Duration
	// settleAlways applies settle outside Kubernetes too (--settle given).
	settleAlways bool
	// egress holds the egress endpoint overrides; nil = keep the default.
	egressURLs                          *[]string
	egressDNS, egressIP, egressPortHost *string
}

// build validates the options. It prints the problem and returns false on
// bad input.
func (o *scanOptions) build(fs *flag.FlagSet, stderr io.Writer) (*scanner, bool) {
	fail := func(err error) (*scanner, bool) {
		fmt.Fprintln(stderr, err)
		return nil, false
	}
	denies := splitList(*o.expectDeny)
	for _, d := range denies {
		if _, err := checks.ParseExpectDeny(d); err != nil {
			return fail(err)
		}
	}
	extraTargets := splitList(*o.targets)
	for i, t := range extraTargets {
		n, err := checks.ParseTarget(t)
		if err != nil {
			return fail(err)
		}
		extraTargets[i] = n
	}
	cidrs := splitList(*o.scanCIDR)
	if _, err := checks.ParseScanCIDRs(cidrs); err != nil {
		return fail(err)
	}
	scanPorts, err := checks.ParsePorts(*o.ports)
	if err != nil {
		return fail(err)
	}
	if len(scanPorts) > 0 && len(cidrs) == 0 {
		return fail(errors.New("--ports only applies to --scan-cidr"))
	}
	if *o.timeout <= 0 {
		// A zero or negative timeout expires every probe at once, which
		// would look like a clean "nothing reachable" report.
		return fail(errors.New("--timeout must be positive"))
	}
	if *o.maxDuration < 0 {
		return fail(errors.New("--max-duration must not be negative"))
	}
	maxDuration := *o.maxDuration
	if len(cidrs) > 0 && !flagSet(fs, "max-duration") {
		maxDuration = scanMaxDuration
	}
	egress, err := o.egressOverrides(fs)
	if err != nil {
		return fail(err)
	}
	if *o.settle < 0 {
		return fail(errors.New("--settle must not be negative"))
	}
	if *o.concurrency < 1 || *o.concurrency > 256 {
		return fail(fmt.Errorf("--concurrency must be between 1 and 256, got %d", *o.concurrency))
	}
	selected, err := checks.Select(checks.All(), splitList(*o.only), splitList(*o.skip))
	if err != nil {
		return fail(err)
	}
	// Flags that name what to probe must reach the check that probes it.
	// Otherwise the check is skipped (or never runs), nothing is reported,
	// and a --fail-on gate passes on segmentation that was never tested.
	for _, need := range []struct {
		flag, check string
		set         bool
	}{
		{"--expect-deny", "network.expect_deny", len(denies) > 0},
		{"--scan-cidr", "network.unauth_services", len(cidrs) > 0},
		{"--targets", "network.unauth_services", len(extraTargets) > 0},
	} {
		if !need.set {
			continue
		}
		if *o.noNetwork {
			return fail(fmt.Errorf("%s needs the network: it cannot be combined with --no-network", need.flag))
		}
		if !selectedID(selected, need.check) {
			return fail(fmt.Errorf("%s is used by check %s, which --only/--skip leaves out", need.flag, need.check))
		}
	}
	return &scanner{
		selected: selected, timeout: *o.timeout, noNetwork: *o.noNetwork,
		concurrency: *o.concurrency, cidrs: cidrs, denies: denies, ports: scanPorts,
		targets: extraTargets, maxDuration: maxDuration,
		settle: *o.settle, settleAlways: flagSet(fs, "settle"),
		egressURLs: egress.urls, egressDNS: egress.dns, egressIP: egress.ip, egressPortHost: egress.portHost,
	}, true
}

// run performs one scan with a fresh environment, bounded by ctx and
// --max-duration.
func (s *scanner) run(ctx context.Context) *report.Report {
	env := check.NewEnv(s.timeout)
	env.NoNetwork = s.noNetwork
	env.Concurrency = s.concurrency
	env.ScanCIDRs = s.cidrs
	env.ExpectDeny = s.denies
	env.ScanPorts = s.ports
	env.Targets = s.targets
	s.applyEgress(env)
	checks.DetectContext(env)
	env.NetworkReadyAt = s.networkReadyAt(processStart, env.Context != nil && env.Context.InKubernetes)

	if s.maxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.maxDuration)
		defer cancel()
	}
	results := check.Run(ctx, env, s.selected)
	return report.New(version, env.Context, results, time.Now())
}

func mirrorJob(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("job", flag.ContinueOnError)
	fs.SetOutput(stderr)
	from := fs.String("from", "", "workload manifest as JSON (Deployment, StatefulSet, DaemonSet, ReplicaSet or Pod); - for stdin")
	defImage := "ghcr.io/shipnines/reachable:" + version
	if version == "dev" {
		defImage = "ghcr.io/shipnines/reachable:latest"
	}
	image := fs.String("image", defImage, "reachable image for the Job")
	copyEnv := fs.Bool("copy-env", false, "copy env valueFrom/envFrom references (Secrets, ConfigMaps); literal values are never copied")
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if *from == "" {
		fmt.Fprintln(stderr, "job: --from FILE or --from - (stdin) is required")
		return 64
	}
	scanArgs := []string{"scan", "--format", "json"}
	if fs.NArg() > 0 {
		scanArgs = append([]string{"scan"}, fs.Args()...)
	}
	in := stdin
	if *from != "-" {
		f, err := os.Open(*from)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 64
		}
		defer f.Close()
		in = f
	}
	job, err := mirror.Build(in, mirror.Options{Image: *image, Args: scanArgs, CopyEnv: *copyEnv})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 64
	}
	if err := mirror.Write(stdout, job); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func merge(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("merge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "md", "output format: md or json")
	out := fs.String("out", "", "write the merged report to this file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if *format != "md" && *format != "json" {
		fmt.Fprintf(stderr, "unknown merge format %q (want md or json)\n", *format)
		return 64
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "merge: give one or more JSON reports (reachable scan --format json)")
		return 64
	}
	var reps []*report.Report
	for _, p := range fs.Args() {
		r, err := report.LoadBaseline(p)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", p, strings.TrimPrefix(err.Error(), "baseline: "))
			return 64
		}
		reps = append(reps, r)
	}
	m := report.Merge(reps, time.Now())

	w := stdout
	var f *os.File
	if *out != "" {
		var err error
		if f, err = os.Create(*out); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		w = f
	}
	var err error
	if *format == "json" {
		err = m.WriteJSON(w)
	} else {
		err = m.WriteMarkdown(w)
	}
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func explain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: reachable explain <check ID | finding ID | report key | search term>")
	}
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 64
	}
	if err := checks.Explain(stdout, checks.All(), fs.Arg(0)); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }

	format := fs.String("format", "", "output format: text, md or json (default: text on a terminal, md otherwise)")
	out := fs.String("out", "", "write the report to this file instead of stdout")
	opts := addScanFlags(fs)
	baseline := fs.String("baseline", "", "previous JSON report: mark findings as new / unchanged / fixed")
	failOnNew := fs.String("fail-on-new", "", "with --baseline: exit 2 if a NEW (or escalated) finding is at or above this severity")
	fix := fs.Bool("fix", false, "add a \"How to close this\" section with ready-to-apply snippets (securityContext patch, Pod Security namespace labels, NetworkPolicies, kubelet config, commands to find the RBAC bindings); never applied")
	failOn := fs.String("fail-on", "", "exit 2 if any finding is at or above this severity (info|low|medium|high|critical)")
	notifyURL := fs.String("notify-url", "", "with --baseline: POST a summary of NEW and escalated findings (IDs, titles, severities; never evidence) to this webhook (Slack-compatible)")
	notifyMin := fs.String("notify-min", "low", "with --notify-url: only notify for new or escalated findings at or above this severity")
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "scan: unexpected argument %q (flags go before it; lists are comma-separated)\n", fs.Arg(0))
		return 64
	}
	var notifyThreshold check.Severity
	if *notifyURL != "" {
		if *baseline == "" {
			fmt.Fprintln(stderr, "--notify-url needs --baseline (it reports NEW findings)")
			return 64
		}
		if err := notify.ValidateURL(*notifyURL); err != nil {
			fmt.Fprintln(stderr, err)
			return 64
		}
		s, err := check.ParseSeverity(*notifyMin)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 64
		}
		notifyThreshold = s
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
	sc, ok := opts.build(fs, stderr)
	if !ok {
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

	// SIGTERM is what Kubernetes sends when a Job hits activeDeadlineSeconds
	// or is deleted: stop the checks and still write the partial report.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rep := sc.run(ctx)
	if base != nil {
		rep.ApplyBaseline(base)
	}
	if *fix {
		rep.Fixes = report.BuildFixes(rep)
	}
	// A failed notification is reported but does not change the exit code:
	// the scan itself succeeded and its report is written below. The
	// warning is printed after the report, so a stream that mixes stderr
	// into stdout (`kubectl logs`) still starts with the JSON.
	var notifyErr error
	if *notifyURL != "" {
		if p := notify.Build(rep, notifyThreshold); p != nil {
			nctx, cancel := context.WithTimeout(context.Background(), notifyBudget)
			notifyErr = notify.Send(nctx, notify.Client(notifyAttemptTimeout), *notifyURL, p)
			cancel()
		}
	}

	w := stdout
	var f *os.File
	var err error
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

	if notifyErr != nil {
		fmt.Fprintln(stderr, "warning:", notifyErr)
	}
	// A failed check produces no findings, so a gate on --fail-on would pass
	// on a scan that never looked. Say so where CI logs show it. Not for
	// JSON on stdout: `kubectl logs` mixes stderr into that stream and the
	// JSON already carries each check's status.
	if failed := failedChecks(rep); len(failed) > 0 && (*format != "json" || *out != "") {
		fmt.Fprintf(stderr, "warning: %d check(s) did not finish, results are incomplete: %s\n", len(failed), strings.Join(failed, ", "))
	}
	if *failOn != "" && rep.Summary.Total > 0 && rep.Summary.Worst >= threshold {
		return 2
	}
	if *failOnNew != "" && rep.NewAtOrAbove(newThreshold) {
		return 2
	}
	return 0
}

const (
	defaultListen   = "127.0.0.1:9469"
	defaultInterval = time.Hour
	// minInterval keeps a misconfigured interval from hammering the
	// services reachable probes (safety rule 5).
	minInterval = time.Minute
)

func serveCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }
	listen := fs.String("listen", defaultListen, "address for /metrics, /report.json and /healthz (the default only answers inside the pod)")
	interval := fs.Duration("interval", defaultInterval, "time between the starts of two scans (at least 1m)")
	reportEndpoint := fs.Bool("report-endpoint", true, "serve the latest JSON report at /report.json (no secret values, but a map of what is reachable)")
	opts := addScanFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "serve: unexpected argument %q\n", fs.Arg(0))
		return 64
	}
	if *interval < minInterval {
		fmt.Fprintf(stderr, "--interval must be at least %s, got %s\n", minInterval, *interval)
		return 64
	}
	sc, ok := opts.build(fs, stderr)
	if !ok {
		return 64
	}
	sc.maxDuration = capDuration(sc.maxDuration, *interval)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveOn(ctx, ln, &serve.Server{Scan: sc.run, Interval: *interval, ReportEndpoint: *reportEndpoint}, stderr)
}

// capDuration bounds a scan's --max-duration (0 = no limit) by the
// interval, so one scan never runs into the next.
func capDuration(maxDuration, interval time.Duration) time.Duration {
	if maxDuration == 0 || maxDuration > interval {
		return interval
	}
	return maxDuration
}

// serveOn serves srv on ln and runs its scan loop until ctx is done.
func serveOn(ctx context.Context, ln net.Listener, srv *serve.Server, stderr io.Writer) int {
	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	fmt.Fprintf(stderr, "reachable %s serving on http://%s (scan every %s)\n", version, ln.Addr(), srv.Interval)
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	loopDone := make(chan struct{})
	go func() { srv.Loop(ctx); close(loopDone) }()

	code := 0
	select {
	case <-ctx.Done():
	case err := <-errc:
		fmt.Fprintln(stderr, err)
		code = 1
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hs.Shutdown(shutCtx)
	if code != 0 {
		// The listener died; the loop only stops with ctx.
		return code
	}
	<-loopDone
	return code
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

// Webhook limits: each attempt, and both attempts plus the retry delay.
const (
	notifyAttemptTimeout = 10 * time.Second
	notifyBudget         = 25 * time.Second
)

const (
	defaultMaxDuration = 60 * time.Second
	// An opt-in --scan-cidr may legitimately take up to its own 15 minute
	// budget, so the run-wide default grows with it.
	scanMaxDuration = 16 * time.Minute
)

type egressFlags struct {
	urls              *[]string
	dns, ip, portHost *string
}

var dnsNameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.?$`)

// egressOverrides validates the --egress-* flags that were given; the
// others stay nil and keep check.NewEnv's defaults.
func (o *scanOptions) egressOverrides(fs *flag.FlagSet) (egressFlags, error) {
	var e egressFlags
	if flagSet(fs, "egress-url") {
		urls := splitList(*o.egressURL)
		for _, u := range urls {
			pu, err := url.Parse(u)
			if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
				return e, fmt.Errorf("--egress-url: %q is not an http(s) URL", u)
			}
		}
		e.urls = &urls
	}
	if flagSet(fs, "egress-dns") {
		v := strings.TrimSpace(*o.egressDNS)
		if v != "" && !dnsNameRe.MatchString(v) {
			return e, fmt.Errorf("--egress-dns: %q is not a DNS name", v)
		}
		e.dns = &v
	}
	if flagSet(fs, "egress-ip") {
		v := strings.TrimSpace(*o.egressIP)
		if v != "" {
			host, port, err := net.SplitHostPort(v)
			if err != nil || net.ParseIP(host) == nil || port == "" {
				return e, fmt.Errorf("--egress-ip: %q is not IP:port (an IP literal, so DNS is not involved)", v)
			}
		}
		e.ip = &v
	}
	if flagSet(fs, "egress-port-host") {
		v := strings.TrimSpace(*o.egressPortHost)
		if v != "" && !dnsNameRe.MatchString(v) && net.ParseIP(v) == nil {
			return e, fmt.Errorf("--egress-port-host: %q is not a host name or IP (no port: every exfiltration port is tried)", v)
		}
		e.portHost = &v
	}
	return e, nil
}

// applyEgress puts the --egress-* overrides into env.
func (s *scanner) applyEgress(env *check.Env) {
	if s.egressURLs != nil {
		env.EgressURLs = *s.egressURLs
	}
	if s.egressDNS != nil {
		env.EgressDNSName = *s.egressDNS
	}
	if s.egressIP != nil {
		env.EgressDirectIP = *s.egressIP
	}
	if s.egressPortHost != nil {
		env.EgressPortHost = *s.egressPortHost
	}
}

// defaultSettle covers the moment between a pod starting and its CNI
// enforcing NetworkPolicy for it (measured at 1-2 s with kindnet; Calico
// and Cilium can lag under load). A scan inside that window reports
// egress and reachability the workload itself does not have.
const defaultSettle = 5 * time.Second

// processStart is when reachable started; --settle counts from it, so in
// serve mode only the first scan can wait.
var processStart = time.Now()

// networkReadyAt is when network checks may start (zero = right away).
func (s *scanner) networkReadyAt(start time.Time, inKubernetes bool) time.Time {
	if s.settle <= 0 || (!inKubernetes && !s.settleAlways) {
		return time.Time{}
	}
	return start.Add(s.settle)
}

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

// failedChecks returns the IDs of checks that ended with an error.
func selectedID(cs []check.Check, id string) bool {
	for _, c := range cs {
		if c.ID() == id {
			return true
		}
	}
	return false
}

func failedChecks(rep *report.Report) []string {
	var out []string
	for _, r := range rep.Results {
		if r.Status == check.StatusError {
			out = append(out, r.Check)
		}
	}
	return out
}
