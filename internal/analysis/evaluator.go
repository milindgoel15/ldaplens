package analysis

import (
	"slices"
	"strings"

	"ldaplens-audit/internal/models"
)

// Correlate adds root cause findings where separate results point together.
// It only links facts that are already in the report.
func Correlate(rep *models.Report) {
	find := func(prefix string, status ...models.Status) []models.Check {
		var out []models.Check
		for _, c := range rep.Checks {
			if strings.HasPrefix(c.ID, prefix) && (len(status) == 0 || slices.Contains(status, c.Status)) {
				out = append(out, c)
			}
		}
		return out
	}
	bad := []models.Status{models.StatusFail, models.StatusWarning}
	add := func(id, title, explanation, cause, fix string, sev models.Severity, conf models.Confidence, related ...[]models.Check) {
		f := models.Finding{
			ID: "rootcause." + id, Title: title, Category: "root-cause", Severity: sev,
			Status: models.StatusWarning, Explanation: explanation, LikelyCause: cause,
			Remediation: fix, Confidence: conf, Evidence: []models.Evidence{}, RelatedChecks: []string{},
		}
		if sev == models.SeverityHigh || sev == models.SeverityCritical {
			f.Status = models.StatusFail
		}
		for _, group := range related {
			for _, c := range group {
				f.RelatedChecks = append(f.RelatedChecks, c.ID)
				f.Evidence = append(f.Evidence, models.Evidence{Source: c.ID, Detail: c.Message})
			}
		}
		rep.Findings = append(rep.Findings, f)
	}

	stopped := append(find("service.active@", bad...), find("service.ntds@", bad...)...)
	// Only local probes can be explained by this host's state.
	var closedLocal []models.Check
	for _, c := range append(find("tcp.ports@127.0.0.1", bad...), find("tcp.connect@ldap", bad...)...) {
		if strings.Contains(c.ID, "127.0.0.1") {
			closedLocal = append(closedLocal, c)
		}
	}
	if len(stopped) > 0 && len(closedLocal) > 0 {
		add("service_down", "Directory service is down",
			"LDAP ports are closed and the service is not running.", "The service stopped.",
			"Start the service after reviewing its logs.",
			models.SeverityCritical, models.ConfidenceConfirmed, stopped, closedLocal)
	}

	tlsBroken := append(find("tls.handshake@", models.StatusFail), find("ldap.starttls@", bad...)...)
	noCert := append(find("config.tls@", bad...), find("cert.ldaps_candidate@", bad...)...)
	noCert = append(noCert, find("config.key_file@", bad...)...)
	noCert = append(noCert, find("config.cert_file@", bad...)...)
	noCert = append(noCert, find("config.key_match@", bad...)...)
	if len(tlsBroken) > 0 && len(noCert) > 0 && allLocal(tlsBroken) {
		add("tls_certificate", "TLS fails because of the server certificate setup",
			"TLS does not work and the certificate setup has a problem.",
			"Missing or unusable certificate or key.",
			"Fix the certificate setup, restart the service and retest.",
			models.SeverityHigh, models.ConfidenceProbable, tlsBroken, noCert)
	}

	// A served certificate that matches nothing on disk suggests a stale load.
	stored := map[string]bool{}
	for _, c := range rep.Certificates {
		if !c.Served && (strings.HasPrefix(c.Endpoint, "file:") || strings.HasPrefix(c.Endpoint, "store:")) {
			stored[c.SHA256] = true
		}
	}
	if len(stored) == 0 {
		return
	}
	for _, c := range rep.Certificates {
		if c.Served && c.Position == 0 && strings.Contains(c.Endpoint, "127.0.0.1") && !stored[c.SHA256] {
			add("stale_certificate", "Served certificate differs from the configured one",
				c.Endpoint+" serves a certificate not found in the inspected sources.",
				"The service was not reloaded after a change, or another source is in use.",
				"Restart the directory service in a maintenance window, then retest.",
				models.SeverityWarning, models.ConfidenceProbable)
			return
		}
	}
}

func allLocal(list []models.Check) bool {
	return !slices.ContainsFunc(list, func(c models.Check) bool { return !strings.Contains(c.ID, "127.0.0.1") })
}
