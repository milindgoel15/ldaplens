// Package windows inspects an Active Directory domain controller. The Go code
// builds on every OS so its analysis can be tested anywhere.
package windows

import (
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ldaplens-audit/internal/checks"
	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/sysexec"
)

//go:embed inspect.ps1
var inspectScript string

var ldapPorts = []int{389, 636, 3268, 3269}

// Collector inspects the local domain controller.
type Collector struct {
	// Query runs the embedded script and returns its JSON.
	Query    func(context.Context, sysexec.Script) ([]byte, error)
	Deep     bool
	SkipLogs bool
	Now      func() time.Time
}

// New returns a collector for the running host.
func New(systemRoot string) Collector {
	return Collector{Now: time.Now, Query: func(ctx context.Context, s sysexec.Script) ([]byte, error) {
		return sysexec.PowerShell(ctx, systemRoot, s)
	}}
}

func (Collector) Name() string { return "active-directory" }

// Script is the exact text that will run.
func (c Collector) Script() sysexec.Script {
	days, read := 1, "$true"
	if c.Deep {
		days = 7
	}
	if c.SkipLogs {
		read = "$false"
	}
	return sysexec.Script(fmt.Sprintf("$EventDays = %d\n$ReadEvents = %s\n%s", days, read, inspectScript))
}

type event struct {
	Time    string `json:"time"`
	ID      int    `json:"id"`
	Level   int    `json:"level"`
	Message string `json:"message"`
}

// data mirrors the script output. A nil pointer or slice means not collected.
type data struct {
	Errors   []string `json:"errors"`
	Computer *struct {
		Domain string `json:"domain"`
		Role   int    `json:"domainRole"`
		Name   string `json:"name"`
	} `json:"computer"`
	NTDS *struct {
		Status string `json:"status"`
	} `json:"ntds"`
	Policy *struct {
		Signing        *int `json:"signing"`
		ChannelBinding *int `json:"channelBinding"`
	} `json:"ldapPolicy"`
	Listeners []struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
	} `json:"listeners"`
	Protocols []struct {
		Name              string `json:"name"`
		Enabled           *int64 `json:"enabled"`
		DisabledByDefault *int64 `json:"disabledByDefault"`
	} `json:"protocols"`
	Ciphers      []string `json:"ciphers"`
	Certificates []struct {
		Store  string `json:"store"`
		HasKey *bool  `json:"hasPrivateKey"`
		DER    string `json:"der"`
	} `json:"certificates"`
	Profiles []struct {
		Name    string `json:"name"`
		Enabled string `json:"enabled"`
		Default string `json:"defaultInbound"`
	} `json:"firewallProfiles"`
	Rules []struct {
		Name    string   `json:"name"`
		Enabled string   `json:"enabled"`
		Action  string   `json:"action"`
		Profile string   `json:"profile"`
		Ports   []string `json:"ports"`
		Remote  []string `json:"remote"`
	} `json:"firewallRules"`
	Schannel  []event `json:"schannelEvents"`
	Directory []event `json:"directoryEvents"`
}

// decode reads each section on its own, so one odd value loses one section
// and not the whole inspection.
func decode(raw []byte) (data, []string, error) {
	var d data
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return d, nil, err
	}
	var bad []string
	for key, value := range generic {
		one, err := json.Marshal(map[string]any{key: normalize(value)})
		if err != nil {
			return d, nil, err
		}
		next := d
		if err := json.Unmarshal(one, &next); err != nil {
			bad = append(bad, key+": unexpected data, section skipped")
			continue
		}
		d = next
	}
	slices.Sort(bad)
	return d, bad, nil
}

// normalize undoes two Windows PowerShell 5.1 habits: {} for "no value", and
// {"value":[...],"Count":n} for some arrays.
func normalize(v any) any {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			return nil
		}
		if list, ok := x["value"].([]any); ok && len(x) == 2 && x["Count"] != nil {
			return normalize(list)
		}
		for k := range x {
			x[k] = normalize(x[k])
		}
	case []any:
		for i := range x {
			x[i] = normalize(x[i])
		}
	}
	return v
}

func (c Collector) Collect(ctx context.Context, _ models.System) (collectors.Result, error) {
	var out collectors.Result
	raw, err := c.Query(ctx, c.Script())
	if err != nil {
		return out, fmt.Errorf("PowerShell inspection: %w", err)
	}
	start := strings.IndexByte(string(raw), '{')
	if start < 0 {
		return out, errors.New("PowerShell returned no data")
	}
	d, bad, err := decode(raw[start:])
	if err != nil {
		return out, fmt.Errorf("PowerShell output: %w", err)
	}
	d.Errors = append(d.Errors, bad...)
	for _, e := range d.Errors {
		out.Errors = append(out.Errors, models.CollectionError{Collector: c.Name(), Message: e})
	}
	for _, step := range []func(*checks.Recorder, *data){c.service, c.listeners, c.policy, c.schannel, c.certificates, c.firewall, c.events} {
		rec := checks.NewRecorder("dc")
		step(rec, &d)
		out.Checks = append(out.Checks, rec.Result.Checks...)
		out.Findings = append(out.Findings, rec.Result.Findings...)
		out.Certificates = append(out.Certificates, rec.Result.Certificates...)
	}
	return out, nil
}

func problem(sev models.Severity, conf models.Confidence, explanation, cause, fix string) *checks.Problem {
	return &checks.Problem{Severity: sev, Confidence: conf, Explanation: explanation, Cause: cause, Remediation: fix}
}

func (c Collector) service(r *checks.Recorder, d *data) {
	if d.Computer != nil {
		r.Add("config.domain", "config", "Domain", models.StatusInfo, d.Computer.Domain, nil,
			checks.Ev("Win32_ComputerSystem", "domain role %d, host %s", d.Computer.Role, d.Computer.Name))
	}
	switch {
	case d.NTDS == nil:
		r.Add("service.ntds", "service", "AD DS service", models.StatusSkipped, "not found or not readable", nil)
	case d.NTDS.Status == "Running":
		r.Add("service.ntds", "service", "AD DS service", models.StatusPass, "running", nil)
	default:
		r.Add("service.ntds", "service", "AD DS service", "", "NTDS is "+d.NTDS.Status, problem(
			models.SeverityCritical, models.ConfidenceConfirmed, "The domain controller cannot serve LDAP.",
			"The service is stopped.", "Check the Directory Service log, then start NTDS."))
	}
}

func (c Collector) listeners(r *checks.Recorder, d *data) {
	if d.Listeners == nil {
		r.Add("listeners", "listeners", "Listeners", models.StatusSkipped, "not collected", nil)
		return
	}
	for _, port := range ldapPorts {
		var addrs []string
		for _, l := range d.Listeners {
			if l.Port == port {
				addrs = append(addrs, l.Address)
			}
		}
		id, title := fmt.Sprintf("listener.%d", port), fmt.Sprintf("Listener %d", port)
		if len(addrs) > 0 {
			r.Add(id, "listeners", title, models.StatusPass, "listening on "+strings.Join(addrs, ", "), nil)
		} else {
			r.Add(id, "listeners", title, models.StatusInfo, "not listening", nil)
		}
	}
}

func (c Collector) policy(r *checks.Recorder, d *data) {
	if d.Policy == nil {
		return
	}
	switch v := d.Policy.Signing; {
	case v == nil:
		r.Add("config.signing", "config", "LDAP signing", models.StatusInfo, "not set; the OS default applies", nil)
	case *v >= 2:
		r.Add("config.signing", "config", "LDAP signing", models.StatusPass, "required", nil)
	default:
		r.Add("config.signing", "config", "LDAP signing", "", "not required", problem(
			models.SeverityWarning, models.ConfidenceConfirmed, "Unsigned SASL binds are accepted.",
			fmt.Sprintf("LDAPServerIntegrity is %d.", *v), "Require signing after auditing event 2889."))
	}
	switch v := d.Policy.ChannelBinding; {
	case v == nil:
		r.Add("config.channel_binding", "config", "Channel binding", models.StatusInfo, "not set; the OS default applies", nil)
	case *v == 0:
		r.Add("config.channel_binding", "config", "Channel binding", "", "disabled", problem(
			models.SeverityWarning, models.ConfidenceConfirmed, "LDAPS binds are open to relay attacks.",
			"LdapEnforceChannelBinding is 0.", "Set it to when supported, then to always."))
	default:
		mode := "when supported"
		if *v == 2 {
			mode = "always"
		}
		r.Add("config.channel_binding", "config", "Channel binding", models.StatusPass, mode, nil)
	}
}

func (c Collector) schannel(r *checks.Recorder, d *data) {
	for _, p := range d.Protocols {
		id := "schannel." + strings.ToLower(strings.NewReplacer(" ", "", ".", "").Replace(p.Name))
		title := "Schannel " + p.Name
		modern := p.Name == "TLS 1.2" || p.Name == "TLS 1.3"
		off := p.Enabled != nil && *p.Enabled == 0
		switch {
		case modern && off:
			sev := models.SeverityHigh
			if p.Name == "TLS 1.3" {
				sev = models.SeverityWarning
			}
			r.Add(id, "schannel", title, "", "disabled in registry", problem(sev, models.ConfidenceConfirmed,
				"Clients needing "+p.Name+" cannot connect.", "Schannel server setting.",
				"Enable "+p.Name+" under SCHANNEL Protocols, then reboot."))
		case off:
			r.Add(id, "schannel", title, models.StatusPass, "disabled in registry", nil)
		case p.Enabled != nil && !modern:
			r.Add(id, "schannel", title, "", "legacy protocol explicitly enabled", problem(
				models.SeverityWarning, models.ConfidenceConfirmed, p.Name+" is deprecated.",
				"Schannel server setting.", "Disable it after confirming no client needs it."))
		case p.Enabled != nil:
			r.Add(id, "schannel", title, models.StatusPass, "enabled in registry", nil)
		default:
			r.Add(id, "schannel", title, models.StatusInfo, "not set; the OS default applies", nil)
		}
	}
	if d.Ciphers == nil {
		return
	}
	// Split defensively: one element must never hold several suite names.
	suites := strings.Fields(strings.Join(d.Ciphers, " "))
	var weak []string
	for _, n := range suites {
		for _, bad := range []string{"RC4", "3DES", "_DES_", "NULL", "EXPORT"} {
			if strings.Contains(n, bad) {
				weak = append(weak, n)
				break
			}
		}
	}
	all := checks.Ev("Get-TlsCipherSuite", "%d suites enabled", len(suites))
	// Evidence is length limited, so list a few names per line.
	evidence := []models.Evidence{all}
	for chunk := range slices.Chunk(weak, 4) {
		evidence = append(evidence, checks.Ev("weak", "%s", strings.Join(chunk, " ")))
	}
	if len(weak) > 0 {
		r.Add("schannel.ciphers", "schannel", "Cipher suites", "", fmt.Sprintf("%d weak suite(s) enabled", len(weak)), problem(
			models.SeverityWarning, models.ConfidenceConfirmed, "Weak suites can be negotiated.",
			"Default or policy cipher list.", "Remove weak suites by policy."), evidence...)
		return
	}
	r.Add("schannel.ciphers", "schannel", "Cipher suites", models.StatusInfo,
		fmt.Sprintf("%d suites enabled", len(suites)), nil, all)
}

func (c Collector) certificates(r *checks.Recorder, d *data) {
	if d.Certificates == nil {
		r.Add("cert.store", "certificate", "Certificate stores", models.StatusSkipped, "not collected", nil)
		return
	}
	now := c.Now()
	name := ""
	if d.Computer != nil && d.Computer.Domain != "" {
		name = d.Computer.Name + "." + d.Computer.Domain
	}
	type candidate struct {
		store string
		cert  *x509.Certificate
	}
	var usable []candidate
	for _, e := range d.Certificates {
		der, err := base64.StdEncoding.DecodeString(e.DER)
		if err != nil {
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		serverAuth := (len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0) ||
			slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
			slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny)
		// The NTDS store does not report key presence, so nil is not a no.
		if serverAuth && (e.HasKey == nil || *e.HasKey) && !cert.IsCA {
			usable = append(usable, candidate{e.Store, cert})
		}
	}
	if len(usable) == 0 {
		r.Add("cert.ldaps_candidate", "certificate", "LDAPS certificate", "", "no usable server certificate in the stores", problem(
			models.SeverityHigh, models.ConfidenceConfirmed, "AD DS cannot offer LDAPS without one.",
			"Never issued, or it lacks a private key or Server Authentication.",
			"Enroll a domain controller certificate with the DC name in SAN."))
		return
	}
	// Prefer certificates that cover this DC and are currently valid.
	score := func(x candidate) int {
		s := 0
		if now.After(x.cert.NotBefore) && now.Before(x.cert.NotAfter) {
			s += 2
		}
		if name != "" && x.cert.VerifyHostname(name) == nil {
			s++
		}
		return s
	}
	slices.SortStableFunc(usable, func(a, b candidate) int {
		if n := score(b) - score(a); n != 0 {
			return n
		}
		return b.cert.NotAfter.Compare(a.cert.NotAfter)
	})
	r.Add("cert.ldaps_candidate", "certificate", "LDAPS certificate", models.StatusPass,
		fmt.Sprintf("%d usable certificate(s) found", len(usable)), nil)
	best := usable[0]
	checks.AnalyzeStored(r, "store:"+best.store, name, []*x509.Certificate{best.cert}, now)
	// Record the rest so the served certificate can be matched to them.
	for _, x := range usable[1:] {
		other := checks.NewRecorder("x")
		checks.AnalyzeStored(other, "store:"+x.store, "", []*x509.Certificate{x.cert}, now)
		r.Result.Certificates = append(r.Result.Certificates, other.Result.Certificates...)
	}
}

// applies reports whether a rule covers any enabled firewall profile.
func applies(ruleProfile string, active []string) bool {
	for _, p := range strings.Split(ruleProfile, ",") {
		if p = strings.TrimSpace(p); p == "Any" || slices.Contains(active, p) {
			return true
		}
	}
	return false
}

func (c Collector) firewall(r *checks.Recorder, d *data) {
	if d.Profiles == nil || d.Rules == nil {
		r.Add("firewall.windows", "firewall", "Windows Firewall", models.StatusSkipped, "not collected", nil)
		return
	}
	var active []string
	blocksByDefault := false
	for _, p := range d.Profiles {
		r.Add("firewall.profile."+strings.ToLower(p.Name), "firewall", "Profile "+p.Name, models.StatusInfo,
			"enabled "+p.Enabled+", default inbound "+p.Default, nil)
		if p.Enabled == "True" {
			active = append(active, p.Name)
			// NotConfigured means Windows blocks inbound by default.
			blocksByDefault = blocksByDefault || p.Default != "Allow"
		}
	}
	if len(active) == 0 {
		return
	}
	for _, port := range ldapPorts {
		var allow, block, scoped []models.Evidence
		for _, rule := range d.Rules {
			if rule.Enabled != "True" || !slices.Contains(rule.Ports, fmt.Sprint(port)) || !applies(rule.Profile, active) {
				continue
			}
			e := checks.Ev("firewall rule", "%s: %s, profile %s", rule.Name, rule.Action, rule.Profile)
			// Unknown sources count as everyone, so a warning is not lost.
			everyone := len(rule.Remote) == 0 || slices.Contains(rule.Remote, "Any")
			switch {
			case rule.Action == "Block" && everyone:
				block = append(block, e)
			case rule.Action == "Block":
				scoped = append(scoped, checks.Ev("firewall rule", "%s: blocks %s", rule.Name, strings.Join(rule.Remote, ", ")))
			default:
				allow = append(allow, e)
			}
		}
		id, title := fmt.Sprintf("firewall.port.%d", port), fmt.Sprintf("Firewall port %d", port)
		fix := "Review inbound rules for this port."
		switch {
		case len(block) > 0:
			r.Add(id, "firewall", title, "", "an enabled block rule matches", problem(models.SeverityWarning,
				models.ConfidenceProbable, "Block rules override allow rules.", "A block rule.", fix), block...)
		case len(allow) == 0 && blocksByDefault:
			r.Add(id, "firewall", title, "", "no enabled allow rule names this port", problem(models.SeverityWarning,
				models.ConfidencePossible, "Remote clients may be blocked. Program based rules were not evaluated.",
				"Missing inbound allow rule.", fix))
		case len(scoped) > 0:
			r.Add(id, "firewall", title, models.StatusInfo, "allowed, but some sources are blocked", nil, append(scoped, allow...)...)
		default:
			r.Add(id, "firewall", title, models.StatusPass, "allowed", nil, allow...)
		}
	}
}

func (c Collector) events(r *checks.Recorder, d *data) {
	if c.SkipLogs {
		r.Add("logs.events", "logs", "Event logs", models.StatusSkipped, "excluded with --no-logs", nil)
		return
	}
	add := func(id, title string, list []event) {
		if list == nil {
			r.Add(id, "logs", title, models.StatusSkipped, "not collected", nil)
			return
		}
		var e []models.Evidence
		for _, ev := range list[:min(len(list), 30)] {
			e = append(e, checks.Ev(fmt.Sprintf("event %d", ev.ID), "%s %s", ev.Time, collectors.Redact(ev.Message)))
		}
		if len(list) == 0 {
			r.Add(id, "logs", title, models.StatusPass, "no warnings or errors", nil)
			return
		}
		r.Add(id, "logs", title, "", fmt.Sprintf("%d relevant event(s)", len(list)), problem(
			models.SeverityWarning, models.ConfidencePossible, "Windows logged related warnings or errors.",
			"See the event text.", "Match event times with affected clients."), e...)
	}
	add("logs.schannel", "Schannel events", d.Schannel)
	add("logs.directory", "Directory Service events", d.Directory)
}
