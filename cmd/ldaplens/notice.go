package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ldaplens-audit/internal/checks"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/platform"
	"ldaplens-audit/internal/sysexec"
)

type notice struct {
	targets []checks.Endpoint
	deep    bool
	output  string
	caFile  string
	goos    string

	inspect, noLogs, checkKey bool
}

// printNotice says what will happen before anything happens. Every line here
// must stay true; SECURITY.md documents the same behavior.
func printNotice(w io.Writer, n notice) {
	targets := n.targets
	if len(targets) == 0 {
		targets = checks.StandardEndpoints("127.0.0.1", "", true)
	}
	out, err := filepath.Abs(n.output)
	if err != nil {
		out = n.output
	}
	mode := "standard"
	if n.deep {
		mode = "deep"
	}
	fmt.Fprintf(w, "\nSECURITY NOTICE\nExecution mode: READ-ONLY, %s\n\nNetwork targets:\n", mode)
	var seen []string
	for _, ep := range targets {
		if !slices.Contains(seen, ep.Address()) {
			seen = append(seen, ep.Address())
			fmt.Fprintf(w, "  %s (%s)\n", ep.Address(), ep.Mode)
		}
	}
	fmt.Fprint(w, `
Planned operations:
  - Detect OS, privileges and directory service
  - Resolve target names through your DNS resolver
  - Open TCP connections to the targets above
  - Perform StartTLS and TLS handshakes
  - Retrieve public certificates
  - Query LDAP RootDSE anonymously
  - Try old TLS versions and weak ciphers
`)
	if n.deep {
		fmt.Fprintf(w, "  - Try %d TLS 1.2 ciphers, one connection each\n", len(checks.TLS12Suites()))
	}
	if n.inspect {
		for _, line := range inspectionPlan(n) {
			fmt.Fprintf(w, "  - %s\n", line)
		}
	}
	if n.caFile != "" {
		fmt.Fprintf(w, "  - Read CA file %s\n", platform.Clean(n.caFile))
	}
	fmt.Fprintf(w, "  - Write timestamped reports in %s\n", platform.Clean(out))
	fmt.Fprint(w, `
Not performed:
  - No configuration, registry, firewall or service changes
  - No LDAP bind, passwords or credentials
  - No report uploads or telemetry
  - No network range scanning
  - No private key is stored or reported
`)
	if !n.checkKey {
		fmt.Fprintln(w, "  - No private key is opened")
	}
	if !n.inspect {
		fmt.Fprintln(w, "  - No local configuration or log reading")
	}
	fmt.Fprint(w, "\nThese probes may appear in server logs or alerts.\n")
	if n.goos == "windows" && n.caFile == "" {
		fmt.Fprintln(w, "Windows may fetch certificates online while checking trust.")
	}
	fmt.Fprintln(w)
}

// inspectionPlan lists local reads and every command that may run.
func inspectionPlan(n notice) []string {
	days := "24 hours"
	if n.deep {
		days = "7 days"
	}
	var out []string
	if n.goos == "windows" {
		out = append(out, "On a domain controller, run PowerShell read commands",
			"Read NTDS, Schannel, certificate and firewall settings")
		if !n.noLogs {
			out = append(out, "Read Schannel and Directory Service events, "+days)
		}
		return out
	}
	out = append(out, "On an OpenLDAP server, read its configuration",
		"Read certificate files, sockets and firewall files")
	commands := []sysexec.Command{sysexec.SlapdVersion, sysexec.ServiceActive, sysexec.ServiceEnabled,
		sysexec.FirewalldState, sysexec.FirewalldZone, sysexec.NftRuleset, sysexec.IptablesRules}
	if !n.noLogs {
		cmd := sysexec.Journal24h
		if n.deep {
			cmd = sysexec.Journal7d
		}
		commands = append(commands, cmd)
	}
	for _, c := range commands {
		out = append(out, "Run: "+sysexec.Describe(c))
	}
	if n.checkKey {
		out = append(out, "Read the private key in memory only")
	}
	return out
}

// confirm asks for consent. Anything but y or yes, including EOF, means no.
func confirm(ctx context.Context, in io.Reader, out io.Writer) (bool, error) {
	fmt.Fprint(out, "Continue? [y/N] ")
	type answer struct {
		line string
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(in, 64)).ReadString('\n')
		done <- answer{line, err}
	}()
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case a := <-done:
		fmt.Fprintln(out)
		v := strings.ToLower(strings.TrimSpace(a.line))
		return v == "y" || v == "yes", nil
	}
}

// printCertificates shows each distinct chain once with the ports using it.
func printCertificates(w io.Writer, certs []models.Certificate) {
	byEndpoint := map[string][]models.Certificate{}
	var order []string
	for _, c := range certs {
		if _, ok := byEndpoint[c.Endpoint]; !ok {
			order = append(order, c.Endpoint)
		}
		byEndpoint[c.Endpoint] = append(byEndpoint[c.Endpoint], c)
	}
	chains := map[string][]string{} // fingerprints to endpoints
	var keys []string
	for _, ep := range order {
		var key strings.Builder
		for _, c := range byEndpoint[ep] {
			fmt.Fprintf(&key, "%s%v;", c.SHA256, c.Served)
		}
		if _, ok := chains[key.String()]; !ok {
			keys = append(keys, key.String())
		}
		chains[key.String()] = append(chains[key.String()], ep)
	}
	labels := map[string]string{
		models.RoleServer: "SERVER", models.RoleIntermediate: "INTERMEDIATE",
		models.RoleRoot: "ROOT", models.RoleOther: "OTHER",
	}
	for _, key := range keys {
		eps := chains[key]
		fmt.Fprintf(w, "\nCertificates on %s\n", strings.Join(eps, ", "))
		for _, c := range byEndpoint[eps[0]] {
			source := "served"
			if !c.Served {
				source = "from local trust store, not served"
				if strings.HasPrefix(c.Endpoint, "store:") || strings.HasPrefix(c.Endpoint, "file:") {
					source = "installed on this server"
				}
			}
			fmt.Fprintf(w, "  %s (%s)\n", labels[c.Role], source)
			fmt.Fprintf(w, "    Subject: %s\n    Issuer:  %s\n", c.Subject, c.Issuer)
			fmt.Fprintf(w, "    Valid:   %s to %s, %d days left\n",
				c.NotBefore.Format(time.DateOnly), c.NotAfter.Format(time.DateOnly), c.DaysLeft)
			if c.Role == models.RoleServer {
				fmt.Fprintf(w, "    SAN:     %s\n    EKU:     %s\n",
					strings.Join(c.SANs, ", "), strings.Join(c.Usages, ", "))
			}
			fmt.Fprintf(w, "    Key:     %s, %s\n    Serial:  %s\n    SHA-256: %s\n",
				c.Key, c.Signature, c.Serial, c.SHA256)
		}
	}
}
