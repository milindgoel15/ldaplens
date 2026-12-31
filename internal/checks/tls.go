package checks

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"ldaplens-audit/internal/ldapwire"
	"ldaplens-audit/internal/models"
)

// errStartTLS marks a failure before the TLS handshake began.
var errStartTLS = errors.New("StartTLS request failed")

// handshake opens a new connection, upgrades it if the endpoint needs that,
// and completes TLS. LDAPS endpoints never receive a StartTLS request.
//
// Verification is disabled here on purpose: certificate problems are analyzed
// separately so they cannot hide protocol results. No secrets are ever sent.
func handshake(ctx context.Context, ep Endpoint, timeout time.Duration, cfg *tls.Config) (*tls.Conn, func(), error) {
	conn, closer, err := dial(ctx, ep.Address(), timeout)
	if err != nil {
		return nil, nil, err
	}
	if ep.Mode == ModeLDAP {
		if err := ldapwire.StartTLS(conn); err != nil {
			closer()
			return nil, nil, fmt.Errorf("%w: %w", errStartTLS, err)
		}
	}
	cfg.InsecureSkipVerify = true
	if net.ParseIP(ep.ServerName) == nil {
		cfg.ServerName = ep.ServerName
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		closer()
		return nil, nil, err
	}
	return tc, closer, nil
}

// remoteAlert returns the TLS alert sent by the server, if there was one.
func remoteAlert(err error) (string, bool) {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		return op.Err.Error(), true
	}
	return "", false
}

func allSuiteIDs() []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, s.ID)
	}
	return ids
}

const closedDetail = "server closed the connection without a TLS alert"

const (
	accepted     = "accepted"
	refused      = "refused"
	inconclusive = "inconclusive"
)

// probe attempts a handshake restricted to cfg and says how it ended.
func probe(ctx context.Context, ep Endpoint, timeout time.Duration, cfg *tls.Config) (string, string) {
	tc, closer, err := handshake(ctx, ep, timeout, cfg)
	if err == nil {
		defer closer()
		return accepted, tls.CipherSuiteName(tc.ConnectionState().CipherSuite)
	}
	if alert, ok := remoteAlert(err); ok {
		return refused, alert
	}
	if kind := classifyNetError(err); kind == "closed by server" || kind == "reset" {
		return inconclusive, closedDetail
	}
	return inconclusive, err.Error()
}

func checkProtocols(ctx context.Context, r *Recorder, ep Endpoint, timeout time.Duration) {
	for _, v := range []struct {
		id, name string
		version  uint16
	}{
		{"tls.version.10", "TLS 1.0", tls.VersionTLS10},
		{"tls.version.11", "TLS 1.1", tls.VersionTLS11},
		{"tls.version.12", "TLS 1.2", tls.VersionTLS12},
		{"tls.version.13", "TLS 1.3", tls.VersionTLS13},
	} {
		cfg := &tls.Config{MinVersion: v.version, MaxVersion: v.version}
		if v.version < tls.VersionTLS13 {
			cfg.CipherSuites = allSuiteIDs()
		}
		outcome, detail := probe(ctx, ep, timeout, cfg)
		e := ev("tls probe", "%s %s: %s", v.name, outcome, detail)
		add := func(st models.Status, msg string, p *Problem) {
			r.Add(v.id, "tls", v.name, st, msg, p, e)
		}
		legacy := v.version < tls.VersionTLS12
		switch {
		case legacy && detail == closedDetail:
			add(models.StatusInfo, "likely disabled; server closed the connection", nil)
		case v.version == tls.VersionTLS13 && detail == closedDetail:
			add(models.StatusInfo, "likely not offered; server closed the connection", nil)
		case outcome == inconclusive:
			add(models.StatusInfo, "could not be determined", nil)
		case legacy && outcome == accepted:
			add("", "legacy protocol accepted", &Problem{
				Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
				Explanation: v.name + " is deprecated by RFC 8996.",
				Cause:       "The server still enables legacy protocols.",
				Remediation: "Disable " + v.name + " after confirming no client needs it.",
			})
		case legacy:
			add(models.StatusPass, "not negotiated", nil)
		case outcome == accepted:
			add(models.StatusPass, "negotiated", nil)
		case v.version == tls.VersionTLS13:
			add(models.StatusInfo, "not offered by server", nil)
		default:
			add("", "not offered by server", &Problem{
				Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
				Explanation: "Many current clients require TLS 1.2 or later.",
				Cause:       "TLS 1.2 is disabled, unsupported, or has no usable cipher.",
				Remediation: "Enable TLS 1.2 in the server's TLS configuration.",
			})
		}
	}
}

// checkWeakCiphers offers only the weak suites Go implements. A refusal says
// nothing about weak suites Go cannot offer.
func checkWeakCiphers(ctx context.Context, r *Recorder, ep Endpoint, timeout time.Duration) {
	var ids []uint16
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	outcome, detail := probe(ctx, ep, timeout, &tls.Config{
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: ids,
	})
	e := ev("tls probe", "%d weak suites offered; %s: %s", len(ids), outcome, detail)
	switch outcome {
	case accepted:
		r.Add("tls.weak_ciphers", "tls", "Weak ciphers", "", "weak suite accepted: "+detail, &Problem{
			Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
			Explanation: "The server negotiated a weak suite. It may lack forward secrecy.",
			Cause:       "The configured cipher list is too permissive.",
			Remediation: "Restrict the server to AEAD suites with forward secrecy.",
		}, e)
	case refused:
		r.Add("tls.weak_ciphers", "tls", "Weak ciphers", models.StatusPass,
			"none of the tested weak suites accepted (partial coverage)", nil, e)
	default:
		r.Add("tls.weak_ciphers", "tls", "Weak ciphers", models.StatusInfo, "could not be determined", nil, e)
	}
}

// TLS12Suites lists the suites deep mode tests one at a time.
func TLS12Suites() []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if slices.Contains(s.SupportedVersions, tls.VersionTLS12) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// checkCipherSupport offers each TLS 1.2 suite alone. Go cannot choose TLS 1.3
// suites, and cannot offer suites it does not implement.
func checkCipherSupport(ctx context.Context, r *Recorder, ep Endpoint, timeout time.Duration) {
	ids := TLS12Suites()
	var ok, unknown []string
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		outcome, _ := probe(ctx, ep, timeout, &tls.Config{
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{id},
		})
		switch outcome {
		case accepted:
			ok = append(ok, tls.CipherSuiteName(id))
		case inconclusive:
			unknown = append(unknown, tls.CipherSuiteName(id))
		}
	}
	r.Add("tls.ciphers", "tls", "Cipher compatibility", models.StatusInfo,
		fmt.Sprintf("%d of %d TLS 1.2 suites accepted, %d undetermined", len(ok), len(ids), len(unknown)), nil,
		ev("accepted", "%s", strings.Join(ok, " ")), ev("undetermined", "%s", strings.Join(unknown, " ")))
}
