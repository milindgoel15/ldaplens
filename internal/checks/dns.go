package checks

import (
	"context"
	"net"
	"strings"
	"time"

	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
)

// DNS checks resolution of one host name.
type DNS struct {
	Host    string
	Timeout time.Duration
}

func (d DNS) Name() string { return "dns " + d.Host }

func (d DNS) Collect(ctx context.Context, _ models.System) (collectors.Result, error) {
	r := &Recorder{scope: d.Host}
	if net.ParseIP(d.Host) != nil {
		r.Add("dns.resolve", "dns", "DNS resolution", models.StatusSkipped, "target is an IP address", nil)
		return r.Result, nil
	}
	ctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", d.Host)
	if err != nil {
		r.Add("dns.resolve", "dns", "DNS resolution", "", "name does not resolve", &Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
			Explanation: "Clients on this host cannot find the server by name.",
			Cause:       "Missing record, wrong DNS server, or resolver failure.",
			Remediation: "Verify the name and this host's DNS configuration.",
		}, ev("resolver", "%v", err))
		return r.Result, nil
	}
	var v4, v6 []string
	for _, ip := range ips {
		if ip.To4() != nil {
			v4 = append(v4, ip.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	evidence := []models.Evidence{
		ev("resolver", "IPv4: %s", strings.Join(v4, ", ")),
		ev("resolver", "IPv6: %s", strings.Join(v6, ", ")),
	}
	// Reverse lookup is informational; its absence is common and harmless here.
	if names, err := net.DefaultResolver.LookupAddr(ctx, ips[0].String()); err == nil {
		evidence = append(evidence, ev("resolver", "reverse %s: %s", ips[0], strings.Join(names, ", ")))
	} else {
		evidence = append(evidence, ev("resolver", "reverse %s: none", ips[0]))
	}
	r.Add("dns.resolve", "dns", "DNS resolution", models.StatusPass, "name resolves", nil, evidence...)
	return r.Result, nil
}
