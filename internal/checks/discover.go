package checks

import (
	"context"
	"fmt"
	"strings"
	"time"

	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
)

// Discovery is the outcome of looking for LDAP ports on one host.
type Discovery struct {
	Result collectors.Result
	Probe  []Endpoint // endpoints worth testing
}

// Discover connects to the automatic endpoints of host and keeps the open
// ones. Explicit endpoints pass through untouched. When required is false, a
// host with no open port is not treated as a problem.
func Discover(ctx context.Context, host string, all []Endpoint, timeout time.Duration, required bool) Discovery {
	var d Discovery
	r := &recorder{scope: host}
	var open []string
	var tried, local, secure bool
	for _, ep := range all {
		if ep.Host != host {
			continue
		}
		if !ep.Auto {
			d.Probe = append(d.Probe, ep)
			continue
		}
		if ctx.Err() != nil {
			break
		}
		tried, local = true, ep.Local
		id, title := fmt.Sprintf("tcp.port.%d", ep.Port), fmt.Sprintf("Port %d", ep.Port)
		_, closer, err := dial(ctx, ep.Address(), timeout)
		if err != nil {
			r.add(id, "tcp", title, models.StatusInfo, "not open: "+classifyNetError(err), nil, ev("tcp", "%v", err))
			continue
		}
		closer()
		r.add(id, "tcp", title, models.StatusInfo, "open", nil)
		d.Probe = append(d.Probe, ep)
		open = append(open, fmt.Sprint(ep.Port))
		secure = secure || ep.Mode == ModeLDAPS
	}

	if tried && ctx.Err() == nil {
		const id, title = "tcp.ports", "LDAP ports"
		switch {
		case len(open) == 0 && !required:
			r.add(id, "tcp", title, models.StatusInfo, "no standard LDAP port is open", nil)
		case len(open) == 0:
			p := &problem{
				severity: models.SeverityHigh, confidence: models.ConfidenceConfirmed,
				explanation: "Ports 389, 636, 3268 and 3269 did not accept a connection.",
				cause:       "Service stopped, firewall, or a custom port.",
				remediation: "Check the service and firewall. Use --target for custom ports.",
			}
			if local {
				p.severity = models.SeverityWarning
			}
			r.add(id, "tcp", title, "", "no standard LDAP port is open", p)
		case !secure:
			r.add(id, "tcp", title, "", "no LDAPS port is open", &problem{
				severity: models.SeverityWarning, confidence: models.ConfidenceConfirmed,
				explanation: "Neither 636 nor 3269 accepts connections. Open: " + strings.Join(open, ", ") + ".",
				cause:       "LDAPS is not enabled, or is filtered.",
				remediation: "Enable LDAPS, or require StartTLS for all clients.",
			})
		default:
			r.add(id, "tcp", title, models.StatusPass, "open: "+strings.Join(open, ", "), nil)
		}
	}
	d.Result = r.result
	return d
}
