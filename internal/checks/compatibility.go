package checks

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/ldapwire"
	"ldaplens-audit/internal/models"
)

// Probe runs every diagnostic against one endpoint.
type Probe struct {
	Endpoint Endpoint
	Trust    Trust
	Timeout  time.Duration // per network operation
	Now      func() time.Time
	Deep     bool // also enumerate TLS 1.2 cipher suites
}

func (p Probe) Name() string { return "probe " + p.Endpoint.String() }

func (p Probe) Collect(ctx context.Context, _ models.System) (collectors.Result, error) {
	ep := p.Endpoint
	viewpoint := "tested from this host"
	if ep.Local {
		viewpoint = "local probe; remote clients may see different results"
	}
	r := &recorder{scope: ep.String(), evidence: []models.Evidence{ev("viewpoint", "%s", viewpoint)}}

	// Discovery already proved that automatic ports are open.
	if !ep.Auto && !checkTCP(ctx, r, ep, p.Timeout) {
		r.add("tls.handshake", "tls", "TLS handshake", models.StatusSkipped, "TCP connection failed", nil)
		r.add("ldap.rootdse", "ldap", "LDAP RootDSE", models.StatusSkipped, "TCP connection failed", nil)
		return r.result, ctx.Err()
	}
	if ep.Mode == ModeLDAP {
		plainRootDSE(ctx, r, ep, p.Timeout)
	}
	p.tls(ctx, r)
	return r.result, ctx.Err()
}

func (p Probe) tls(ctx context.Context, r *recorder) {
	ep := p.Endpoint
	start := time.Now()
	conn, closer, err := handshake(ctx, ep, p.Timeout, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: allSuiteIDs()})
	if err != nil {
		p.tlsFailure(r, err)
		if errors.Is(err, errStartTLS) {
			return
		}
		// Version probes still help explain a failed negotiation.
		checkProtocols(ctx, r, ep, p.Timeout)
		return
	}
	defer closer()
	state := conn.ConnectionState()
	if ep.Mode == ModeLDAP {
		r.add("ldap.starttls", "ldap", "StartTLS", models.StatusPass, "upgrade succeeded", nil)
	}
	r.add("tls.handshake", "tls", "TLS handshake", models.StatusPass,
		"negotiated "+tls.VersionName(state.Version), nil,
		ev("tls", "cipher: %s", tls.CipherSuiteName(state.CipherSuite)),
		ev("tls", "duration including connect: %s", time.Since(start).Round(time.Millisecond)))

	analyzeChain(r, ep, state.PeerCertificates, p.Trust, p.Now())
	if ep.Mode == ModeLDAPS {
		checkRootDSE(r, conn, "LDAPS")
	}
	checkProtocols(ctx, r, ep, p.Timeout)
	checkWeakCiphers(ctx, r, ep, p.Timeout)
	if p.Deep {
		checkCipherSupport(ctx, r, ep, p.Timeout)
	}
}

func (p Probe) tlsFailure(r *recorder, err error) {
	if errors.Is(err, errStartTLS) {
		pr := &problem{
			severity: models.SeverityWarning, confidence: models.ConfidenceConfirmed,
			explanation: "Connections on this port cannot be upgraded to TLS.",
			cause:       "TLS is not configured, or StartTLS is disabled.",
			remediation: "Configure a server certificate, or require LDAPS for clients.",
		}
		var re *ldapwire.ResultError
		if !errors.As(err, &re) {
			pr.confidence = models.ConfidenceProbable
		}
		r.add("ldap.starttls", "ldap", "StartTLS", "", "not available", pr, ev("ldap", "%v", err))
		r.add("tls.handshake", "tls", "TLS handshake", models.StatusSkipped, "StartTLS unavailable", nil)
		return
	}
	pr := &problem{
		severity: models.SeverityHigh, confidence: models.ConfidenceConfirmed,
		explanation: "TLS could not be established on this endpoint.",
		cause:       "Possibly no usable certificate or private key on the server.",
		remediation: "Check the server certificate configuration and TLS logs.",
	}
	detail := []models.Evidence{ev("tls", "%v", err)}
	if alert, ok := remoteAlert(err); ok {
		pr.cause = "The server rejected the handshake. Protocol, cipher or certificate settings."
		detail = append(detail, ev("tls alert", "%s", alert))
	}
	r.add("tls.handshake", "tls", "TLS handshake", "", "handshake failed: "+classifyNetError(err), pr, detail...)
}
