package linux

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ldaplens-audit/internal/checks"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/sysexec"
)

var blockWord = regexp.MustCompile(`(?i)\b(drop|reject|deny)\b`)

// mentionsPort returns rule lines that name one of the ports.
func mentionsPort(text string, ports []int) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "port") && !strings.HasPrefix(line, "### tuple") {
			continue
		}
		for _, p := range ports {
			if regexp.MustCompile(`(^|[^\d.])` + strconv.Itoa(p) + `($|[^\d.])`).MatchString(line) {
				out = append(out, strings.TrimSpace(line))
				break
			}
		}
	}
	return out
}

func block(rec *checks.Recorder, tool, msg string, lines []string) {
	var e []models.Evidence
	for _, l := range lines[:min(len(lines), 20)] {
		e = append(e, checks.Ev(tool, "%s", l))
	}
	rec.Add("firewall."+tool, "firewall", "Firewall "+tool, "", msg, &checks.Problem{
		Severity: models.SeverityWarning, Confidence: models.ConfidencePossible,
		Explanation: "Remote clients may be unable to connect. Rule order was not evaluated.",
		Cause:       "A host firewall rule or default policy.",
		Remediation: "Review the firewall rules for your LDAP ports.",
	}, e...)
}

func info(rec *checks.Recorder, tool, msg string, lines []string) {
	var e []models.Evidence
	for _, l := range lines[:min(len(lines), 20)] {
		e = append(e, checks.Ev(tool, "%s", l))
	}
	rec.Add("firewall."+tool, "firewall", "Firewall "+tool, models.StatusInfo, msg, nil, e...)
}

func (r *run) firewall() {
	rec := checks.NewRecorder("local")
	defer func() { r.add(rec) }()
	found := false

	if conf, err := r.read("/etc/ufw/ufw.conf"); err == nil && strings.Contains(strings.ToLower(string(conf)), "\nenabled=yes") {
		found = true
		r.ufw(rec)
	}
	if out, _ := r.Exec(r.ctx, sysexec.FirewalldState); firstLine(out) == "running" {
		found = true
		zone, err := r.Exec(r.ctx, sysexec.FirewalldZone)
		if err != nil {
			r.fail("firewalld", err)
		} else {
			var missing []string
			for _, p := range r.ports {
				service := map[int]string{389: "ldap", 636: "ldaps"}[p]
				allowed := regexp.MustCompile(fmt.Sprintf(`(?m)^\s*ports:.*\b%d/tcp\b`, p)).Match(zone) ||
					(service != "" && regexp.MustCompile(`(?m)^\s*services:.*\s`+service+`(\s|$)`).Match(zone))
				if !allowed {
					missing = append(missing, strconv.Itoa(p))
				}
			}
			lines := strings.Split(strings.TrimSpace(string(zone)), "\n")
			if len(missing) > 0 {
				block(rec, "firewalld", "default zone does not allow "+strings.Join(missing, ", "), lines)
			} else {
				info(rec, "firewalld", "default zone allows the LDAP ports", lines)
			}
		}
	}
	for tool, cmd := range map[string]sysexec.Command{"nftables": sysexec.NftRuleset, "iptables": sysexec.IptablesRules} {
		out, err := r.Exec(r.ctx, cmd)
		if errors.Is(err, sysexec.ErrNotFound) {
			continue
		}
		if err != nil {
			r.fail(tool, err)
			continue
		}
		text := strings.TrimSpace(string(out))
		if text == "" {
			continue
		}
		found = true
		lines := mentionsPort(text, r.ports)
		blocked := slices.ContainsFunc(lines, blockWord.MatchString)
		if blocked {
			block(rec, tool, "a rule drops or rejects an LDAP port", lines)
		} else {
			info(rec, tool, fmt.Sprintf("%d rule line(s) mention LDAP ports; policy not evaluated", len(lines)), lines)
		}
	}
	if !found {
		rec.Add("firewall.none", "firewall", "Firewall", models.StatusInfo,
			"no active host firewall detected, or not readable", nil)
	}
	slices.SortFunc(rec.Result.Checks, func(a, b models.Check) int { return strings.Compare(a.ID, b.ID) })
}

func (r *run) ufw(rec *checks.Recorder) {
	rules, err := r.read("/etc/ufw/user.rules")
	if err != nil {
		info(rec, "ufw", "enabled; rules not readable without root", nil)
		return
	}
	defaults, _ := r.read("/etc/default/ufw")
	denyDefault := strings.Contains(string(defaults), `DEFAULT_INPUT_POLICY="DROP"`) ||
		strings.Contains(string(defaults), `DEFAULT_INPUT_POLICY="REJECT"`)
	// Each rule is recorded as: ### tuple ### action proto port ...
	lines := mentionsPort(string(rules), r.ports)
	var problems []string
	for _, p := range r.ports {
		allow, deny := false, false
		for _, l := range lines {
			f := strings.Fields(l)
			if len(f) < 6 || f[0] != "###" || !slices.Contains(strings.Split(f[5], ","), strconv.Itoa(p)) {
				continue
			}
			allow = allow || strings.HasPrefix(f[3], "allow") || strings.HasPrefix(f[3], "limit")
			deny = deny || strings.HasPrefix(f[3], "deny") || strings.HasPrefix(f[3], "reject")
		}
		// Application profile rules name no port, so absence is only a hint.
		if deny || (denyDefault && !allow) {
			problems = append(problems, strconv.Itoa(p))
		}
	}
	if len(problems) > 0 {
		block(rec, "ufw", "may block port "+strings.Join(problems, ", "), lines)
		return
	}
	info(rec, "ufw", "enabled; no block found for LDAP ports", lines)
}
