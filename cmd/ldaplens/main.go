// Command ldaplens is the LDAPLens agent.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"ldaplens-audit/internal/analysis"
	"ldaplens-audit/internal/checks"
	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/engine"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/platform"
	"ldaplens-audit/internal/reporting"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "0.4.1-dev"

const (
	exitOK        = 0
	exitFindings  = 1
	exitError     = 2
	exitDeclined  = 3
	exitCancelled = 130
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, platform.Detect)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, detect func() platform.Result) int {
	fs := flag.NewFlagSet("ldaplens", flag.ContinueOnError)
	fs.SetOutput(stderr)
	output := fs.String("output", reporting.DefaultDir, "directory for reports")
	format := fs.String("format", "all", "report format: all, json or html")
	deep := fs.Bool("deep", false, "more ciphers and 7 days of logs")
	noLogs := fs.Bool("no-logs", false, "do not read logs or events")
	checkKey := fs.Bool("check-key", false, "Linux: read the private key in memory to match it")
	localFlag := fs.Bool("local", false, "also inspect this server when --target is used")
	yes := fs.Bool("yes", false, "accept the security notice without prompting")
	planOnly := fs.Bool("plan", false, "print planned operations and exit")
	showVersion := fs.Bool("version", false, "print version and exit")

	timeout := fs.Duration("timeout", 5*time.Second, "timeout for each network operation")
	caFile := fs.String("ca-file", "", "PEM roots to trust instead of the system store")
	serverName := fs.String("server-name", "", "name the certificate must cover (one target host only)")
	var targets []checks.Endpoint
	fs.Func("target", "host, host:port or ldap(s)://host:port; repeatable", func(s string) error {
		eps, err := checks.ParseTarget(s)
		targets = append(targets, eps...)
		return err
	})

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument: %q\n", fs.Arg(0))
		return exitError
	}
	if *showVersion {
		fmt.Fprintln(stdout, models.ProductName, version)
		return exitOK
	}
	formats := []string{*format}
	switch *format {
	case "all":
		formats = []string{"json", "html"}
	case "json", "html":
	default:
		fmt.Fprintf(stderr, "unsupported format %q: use all, json or html\n", *format)
		return exitError
	}

	if *timeout <= 0 || *timeout > time.Minute {
		fmt.Fprintln(stderr, "--timeout must be above 0 and at most 1m")
		return exitError
	}
	if len(targets) > maxEndpoints {
		fmt.Fprintf(stderr, "at most %d endpoints per run\n", maxEndpoints)
		return exitError
	}
	if *serverName != "" {
		for i := range targets {
			if targets[i].Host != targets[0].Host {
				fmt.Fprintln(stderr, "--server-name needs a single target host")
				return exitError
			}
			targets[i].ServerName = *serverName
		}
		if len(targets) == 0 {
			fmt.Fprintln(stderr, "--server-name needs --target")
			return exitError
		}
	}
	fmt.Fprintf(stdout, "%s\nVersion %s\n", models.ProductName, version)
	inspect := len(targets) == 0 || *localFlag
	printNotice(stdout, notice{targets: targets, deep: *deep, output: *output, caFile: *caFile, goos: runtime.GOOS,
		inspect: inspect, noLogs: *noLogs, checkKey: *checkKey})
	if *planOnly {
		return exitOK
	}
	if !*yes {
		ok, err := confirm(ctx, stdin, stdout)
		if ctx.Err() != nil {
			return exitCancelled
		}
		if err != nil || !ok {
			fmt.Fprintln(stderr, "Not confirmed. Nothing was tested. Use --yes for unattended runs.")
			return exitDeclined
		}
	}
	trust, err := loadTrust(*caFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}

	fmt.Fprintln(stdout, "Detecting environment...")
	det := detect()
	rep := models.NewReport(version, time.Now())
	rep.Metadata.Deep = *deep
	rep.System = det.System
	rep.CollectionErrors = append(rep.CollectionErrors, det.Errors...)
	rep.Checks = append(rep.Checks, engine.EnvironmentChecks(det.System)...)

	switch local := localCollector(det.System, localOptions{deep: *deep, skipLogs: *noLogs, checkKey: *checkKey}); {
	case !inspect:
		rep.Checks = append(rep.Checks, engine.NotInspected("remote audit; add --local to inspect this host")...)
	case local == nil:
		rep.Checks = append(rep.Checks, engine.NotInspected("no supported directory service on this host")...)
	default:
		fmt.Fprintln(stdout, "Inspecting local server...")
		engine.Runner{Collectors: []collectors.Collector{local}, Timeout: 3 * time.Minute}.Run(ctx, rep)
	}

	required := true
	if len(targets) == 0 {
		name := det.System.FQDN
		if name == "" {
			name = det.System.Hostname
		}
		if name == "" {
			name = "localhost"
		}
		targets = checks.StandardEndpoints("127.0.0.1", name, true)
		// Closed ports are only a problem where a directory service exists.
		required = len(det.System.DirectoryServices) > 0
	}
	fmt.Fprintln(stdout, "Testing LDAP endpoints...")
	var list []collectors.Collector
	for _, host := range hostsOf(targets) {
		list = append(list, checks.DNS{Host: host, Timeout: *timeout})
		found := checks.Discover(ctx, host, targets, *timeout, required)
		rep.Checks = append(rep.Checks, found.Result.Checks...)
		rep.Findings = append(rep.Findings, found.Result.Findings...)
		for _, ep := range found.Probe {
			list = append(list, checks.Probe{Endpoint: ep, Trust: trust, Timeout: *timeout, Now: time.Now, Deep: *deep})
		}
	}
	perEndpoint := 10**timeout + 10*time.Second
	if *deep {
		perEndpoint += time.Duration(len(checks.TLS12Suites())) * *timeout
	}
	engine.Runner{Collectors: list, Timeout: perEndpoint}.Run(ctx, rep)
	analysis.Apply(rep)

	for _, c := range rep.Checks {
		if c.Status != models.StatusSkipped {
			fmt.Fprintf(stdout, "[%s] %s: %s\n", c.Status, c.Title, c.Message)
		}
	}
	printCertificates(stdout, rep.Certificates)

	paths, err := reporting.Write(*output, rep, formats...)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	s := rep.Summary
	headline := "Audit completed."
	if rep.Metadata.Interrupted {
		headline = "Audit cancelled. Partial report saved."
	}
	fmt.Fprintf(stdout, "%s\nResults:\n  Passed:   %d\n  Failed:   %d\n  Warnings: %d\n  Skipped:  %d\n  Errors:   %d\nReports:\n  %s\n",
		headline, s.Passed, s.Failed, s.Warnings, s.Skipped, s.Errors, strings.Join(paths, "\n  "))
	fmt.Fprintln(stdout, "Treat the report as sensitive infrastructure data.")

	if len(rep.Findings) > 0 {
		fmt.Fprintln(stdout, "Findings:")
		for _, f := range rep.Findings {
			fmt.Fprintf(stdout, "  [%s] %s\n", f.Severity, f.Title)
		}
	}
	switch {
	case rep.Metadata.Interrupted:
		return exitCancelled
	case s.Errors > 0:
		return exitError
	case s.Failed > 0:
		return exitFindings
	}
	return exitOK
}

const maxEndpoints = 16

// hostsOf returns each target host once, in order.
func hostsOf(targets []checks.Endpoint) []string {
	var out []string
	for _, ep := range targets {
		if !slices.Contains(out, ep.Host) {
			out = append(out, ep.Host)
		}
	}
	return out
}

func loadTrust(path string) (checks.Trust, error) {
	if path == "" {
		return checks.Trust{Source: "operating system trust store of this host"}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return checks.Trust{}, fmt.Errorf("CA file: %w", err)
	}
	defer f.Close()
	pem, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return checks.Trust{}, fmt.Errorf("CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return checks.Trust{}, errors.New("CA file holds no PEM certificates")
	}
	return checks.Trust{Roots: pool, Source: "CA file " + path}, nil
}
