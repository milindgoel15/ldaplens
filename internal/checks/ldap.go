package checks

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"ldaplens-audit/internal/ldapwire"
	"ldaplens-audit/internal/models"
)

func checkRootDSE(r *Recorder, rw io.ReadWriter, transport string) {
	const id, title = "ldap.rootdse", "LDAP RootDSE"
	attrs, err := ldapwire.RootDSE(rw)
	if err != nil {
		p := &Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
			Explanation: "The port accepts connections but did not answer an LDAP query.",
			Cause:       "Not an LDAP service, or the service is unhealthy.",
			Remediation: "Check the directory service and its logs.",
		}
		var re *ldapwire.ResultError
		if errors.As(err, &re) {
			p.Severity = models.SeverityWarning
			p.Explanation = "The server speaks LDAP but refused the anonymous query."
			p.Cause = "Server policy restricts anonymous or cleartext access."
			p.Remediation = "No action if this policy is intended."
		}
		r.Add(id, "ldap", title, "", "RootDSE query over "+transport+" failed", p, ev("ldap", "%v", err))
		return
	}
	var names []string
	for k := range attrs {
		names = append(names, k)
	}
	slices.Sort(names)
	var evidence []models.Evidence
	for _, k := range names {
		evidence = append(evidence, ev("rootDSE", "%s: %s", k, strings.Join(attrs[k], ", ")))
	}
	r.Add(id, "ldap", title, models.StatusPass, "answered over "+transport, nil, evidence...)
}

// plainRootDSE queries an ldap endpoint without TLS.
func plainRootDSE(ctx context.Context, r *Recorder, ep Endpoint, timeout time.Duration) {
	conn, closer, err := dial(ctx, ep.Address(), timeout)
	if err != nil {
		r.Add("ldap.rootdse", "ldap", "LDAP RootDSE", models.StatusError, "connection failed: "+classifyNetError(err), nil)
		return
	}
	defer closer()
	checkRootDSE(r, conn, "plaintext LDAP")
}
