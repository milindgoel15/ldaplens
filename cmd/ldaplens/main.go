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
var version = "0.2.0-dev"

const (
	exitOK        = 0
	exitFindings  = 1
	exitError     = 2
	exitCancelled = 130
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, platform.Detect)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, detect func() platform.Result) int {
	fs := flag.NewFlagSet("ldaplens", flag.ContinueOnError)
	fs.SetOutput(stderr)
	output := fs.String("output", ".", "directory for reports")
	format := fs.String("format", "json", "report format: json (html is not yet implemented)")
	deep := fs.Bool("deep", false, "deeper inspection (no extra checks yet)")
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
	if *format != "json" {
		fmt.Fprintf(stderr, "unsupported format %q: only json is implemented\n", *format)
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
	trust, err := loadTrust(*caFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}

	fmt.Fprintf(stdout, "%s\nVersion %s\nDetecting environment...\n", models.ProductName, version)
	det := detect()
	rep := models.NewReport(version, time.Now())
	rep.Metadata.Deep = *deep
	rep.System = det.System
	rep.CollectionErrors = append(rep.CollectionErrors, det.Errors...)
	rep.Checks = append(rep.Checks, engine.EnvironmentChecks(det.System)...)
	rep.Checks = append(rep.Checks, engine.PendingChecks()...)

	if len(targets) == 0 {
		targets = localEndpoints(det.System)
	}
	var list []collectors.Collector
	if len(targets) == 0 {
		rep.Checks = append(rep.Checks, models.Check{
			ID: "network", Title: "Network diagnostics", Category: "network",
			Status: models.StatusSkipped, Message: "no local directory service; use --target",
		})
	} else {
		fmt.Fprintln(stdout, "Testing LDAP endpoints...")
		hosts := map[string]bool{}
		for _, ep := range targets {
			if !hosts[ep.Host] {
				hosts[ep.Host] = true
				list = append(list, checks.DNS{Host: ep.Host, Timeout: *timeout})
			}
		}
		for _, ep := range targets {
			list = append(list, checks.Probe{Endpoint: ep, Trust: trust, Timeout: *timeout, Now: time.Now})
		}
	}
	// Each endpoint makes about eight connections.
	engine.Runner{Collectors: list, Timeout: 10**timeout + 10*time.Second}.Run(ctx, rep)
	analysis.Apply(rep)

	for _, c := range rep.Checks {
		if c.Status != models.StatusSkipped {
			fmt.Fprintf(stdout, "[%s] %s: %s\n", c.Status, c.Title, c.Message)
		}
	}
	if *deep {
		fmt.Fprintln(stdout, "Note: --deep adds no checks in this version.")
	}

	path, err := reporting.WriteJSON(*output, rep)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	s := rep.Summary
	headline := "Audit completed. Server configuration was not inspected."
	if rep.Metadata.Interrupted {
		headline = "Audit cancelled. Partial report saved."
	}
	fmt.Fprintf(stdout, "%s\nResults:\n  Passed:   %d\n  Failed:   %d\n  Warnings: %d\n  Skipped:  %d\n  Errors:   %d\nReport:\n  %s\n",
		headline, s.Passed, s.Failed, s.Warnings, s.Skipped, s.Errors, path)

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

// localEndpoints returns what to probe when no target was given.
func localEndpoints(s models.System) []checks.Endpoint {
	var ports []int
	for _, d := range s.DirectoryServices {
		switch d.Type {
		case models.DirOpenLDAP:
			ports = []int{389, 636}
		case models.DirActiveDirectory:
			ports = []int{389, 636, 3268, 3269}
		}
	}
	name := s.Hostname
	if name == "" {
		name = "localhost"
	}
	var out []checks.Endpoint
	for _, p := range ports {
		mode := checks.ModeLDAP
		if p == 636 || p == 3269 {
			mode = checks.ModeLDAPS
		}
		out = append(out, checks.Endpoint{Host: "127.0.0.1", ServerName: name, Port: p, Mode: mode, Local: true})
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
