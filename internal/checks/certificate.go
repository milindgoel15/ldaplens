package checks

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/platform"
)

const expiryWarning = 30 * 24 * time.Hour

// Trust is the trust anchor set used for chain validation.
type Trust struct {
	Roots  *x509.CertPool // nil means the operating system store
	Source string
}

func roleOf(position int, c *x509.Certificate) string {
	switch {
	case position == 0:
		return models.RoleServer
	case c.IsCA && bytes.Equal(c.RawSubject, c.RawIssuer):
		return models.RoleRoot
	case c.IsCA:
		return models.RoleIntermediate
	}
	return models.RoleOther
}

func certificateInfo(endpoint string, position int, role string, served bool, c *x509.Certificate, now time.Time) models.Certificate {
	sans := []string{}
	for _, n := range c.DNSNames {
		sans = append(sans, platform.Clean(n))
	}
	for _, ip := range c.IPAddresses {
		sans = append(sans, ip.String())
	}
	usages := []string{}
	for _, u := range c.ExtKeyUsage {
		usages = append(usages, u.String())
	}
	for _, u := range c.UnknownExtKeyUsage {
		usages = append(usages, u.String())
	}
	key := c.PublicKeyAlgorithm.String()
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		key = fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		key = "ECDSA " + k.Curve.Params().Name
	}
	return models.Certificate{
		Endpoint: endpoint, Position: position, Role: role, Served: served,
		Subject: platform.Clean(c.Subject.String()), Issuer: platform.Clean(c.Issuer.String()),
		Serial: c.SerialNumber.Text(16), NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		DaysLeft: int(math.Floor(c.NotAfter.Sub(now).Hours() / 24)), SANs: sans, Usages: usages,
		Key: key, Signature: c.SignatureAlgorithm.String(), SHA256: fmt.Sprintf("%x", sha256.Sum256(c.Raw)),
	}
}

// analyzeChain evaluates the certificates exactly as the server sent them.
func analyzeChain(r *recorder, ep Endpoint, chain []*x509.Certificate, trust Trust, now time.Time) {
	if len(chain) == 0 {
		r.add("cert.presented", "certificate", "Certificate", models.StatusError, "no certificate received", nil)
		return
	}
	leaf := chain[0]
	var roles []string
	for i, c := range chain {
		info := certificateInfo(ep.String(), i, roleOf(i, c), true, c, now)
		r.result.Certificates = append(r.result.Certificates, info)
		roles = append(roles, info.Role)
	}
	r.add("cert.presented", "certificate", "Certificate inventory", models.StatusInfo,
		"served: "+strings.Join(roles, ", "), nil)

	checkValidity(r, leaf, now)
	checkIssuerValidity(r, chain[1:], now)
	checkName(r, ep, leaf)
	checkUsage(r, leaf)
	checkStrength(r, chain)
	checkTrust(r, chain, trust, now)
}

func checkValidity(r *recorder, leaf *x509.Certificate, now time.Time) {
	e := ev("served certificate 0", "valid %s to %s", leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	const id, title = "cert.validity", "Certificate validity"
	renew := "Issue a new certificate and reload it in the directory service."
	switch {
	case now.After(leaf.NotAfter):
		r.add(id, "certificate", title, "", "certificate has expired", &problem{
			severity: models.SeverityCritical, confidence: models.ConfidenceConfirmed,
			explanation: "Validating clients will reject the connection.",
			cause:       "The certificate was not renewed, or the old one is still loaded.",
			remediation: renew,
		}, e)
	case now.Before(leaf.NotBefore):
		r.add(id, "certificate", title, "", "certificate is not yet valid", &problem{
			severity: models.SeverityHigh, confidence: models.ConfidenceConfirmed,
			explanation: "Clients will reject the connection until the start date.",
			cause:       "Wrong clock on this host or the issuing CA.",
			remediation: "Check time synchronization, then reissue if needed.",
		}, e)
	case leaf.NotAfter.Sub(now) < expiryWarning:
		r.add(id, "certificate", title, "", "certificate expires within 30 days", &problem{
			severity: models.SeverityWarning, confidence: models.ConfidenceConfirmed,
			explanation: "An outage will follow if it is not replaced.",
			cause:       "Renewal is due.",
			remediation: renew,
		}, e)
	default:
		r.add(id, "certificate", title, models.StatusPass, "within validity period", nil, e)
	}
}

// checkIssuerValidity covers the served CA certificates, not only the leaf.
func checkIssuerValidity(r *recorder, issuers []*x509.Certificate, now time.Time) {
	for i, c := range issuers {
		left := c.NotAfter.Sub(now)
		if left >= expiryWarning {
			continue
		}
		p := &problem{
			severity: models.SeverityWarning, confidence: models.ConfidenceConfirmed,
			explanation: "Clients may reject chains through an expired CA certificate.",
			cause:       "The served CA certificate is due for renewal.",
			remediation: "Renew the CA certificate and serve the new chain.",
		}
		msg := "served CA certificate expires within 30 days"
		if left < 0 {
			p.severity, msg = models.SeverityHigh, "served CA certificate has expired"
		}
		r.add(fmt.Sprintf("cert.issuer_validity.%d", i+1), "certificate", "CA certificate validity", "", msg, p,
			ev("served chain", "%s expires %s", c.Subject, c.NotAfter.UTC().Format(time.RFC3339)))
	}
}

func checkName(r *recorder, ep Endpoint, leaf *x509.Certificate) {
	const id, title = "cert.name", "Certificate name match"
	e := ev("served certificate 0", "checked %q against SAN %s", ep.ServerName, strings.Join(leaf.DNSNames, ", "))
	if err := leaf.VerifyHostname(ep.ServerName); err == nil {
		r.add(id, "certificate", title, models.StatusPass, "SAN covers "+ep.ServerName, nil, e)
		return
	}
	p := &problem{
		severity: models.SeverityHigh, confidence: models.ConfidenceConfirmed,
		explanation: "Clients using this name will reject the certificate.",
		cause:       "The SAN list omits the name clients connect with.",
		remediation: "Reissue the certificate with every client facing name in SAN.",
	}
	if ep.Local {
		p.severity, p.confidence = models.SeverityWarning, models.ConfidencePossible
		p.explanation = "The local hostname is not in SAN. Clients may use another name."
		p.remediation = "Rerun with --target using the name clients use."
	}
	r.add(id, "certificate", title, "", "SAN does not cover "+ep.ServerName, p, e)
}

func checkUsage(r *recorder, leaf *x509.Certificate) {
	const id, title = "cert.eku", "Certificate usage"
	unrestricted := len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0
	if unrestricted || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		r.add(id, "certificate", title, models.StatusPass, "usable for server authentication", nil)
		return
	}
	r.add(id, "certificate", title, "", "EKU lacks Server Authentication", &problem{
		severity: models.SeverityHigh, confidence: models.ConfidenceConfirmed,
		explanation: "This certificate is not permitted to identify a server.",
		cause:       "It was issued from the wrong template.",
		remediation: "Reissue with the Server Authentication EKU.",
	})
}

func checkStrength(r *recorder, chain []*x509.Certificate) {
	var weak []string
	for i, c := range chain {
		if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
			weak = append(weak, fmt.Sprintf("certificate %d: RSA %d", i, k.N.BitLen()))
		}
		// A root's own signature is not used for trust.
		selfSigned := bytes.Equal(c.RawSubject, c.RawIssuer)
		switch c.SignatureAlgorithm {
		case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1:
			if !selfSigned {
				weak = append(weak, fmt.Sprintf("certificate %d: %s", i, c.SignatureAlgorithm))
			}
		}
	}
	if len(weak) == 0 {
		r.add("cert.strength", "certificate", "Certificate strength", models.StatusPass, "key and signature sizes acceptable", nil)
		return
	}
	r.add("cert.strength", "certificate", "Certificate strength", "", strings.Join(weak, "; "), &problem{
		severity: models.SeverityWarning, confidence: models.ConfidenceConfirmed,
		explanation: "Weak keys or signatures are rejected by many clients.",
		cause:       "Old issuance settings.",
		remediation: "Reissue with RSA 2048 or better and SHA-256.",
	})
}

func checkTrust(r *recorder, chain []*x509.Certificate, trust Trust, now time.Time) {
	const id, title = "cert.chain", "Certificate chain"
	leaf := chain[0]
	served := x509.NewCertPool()
	for _, c := range chain[1:] {
		served.AddCert(c)
	}
	// Judge trust separately from leaf expiry, which has its own check.
	at := now
	if now.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Second)
	} else if now.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(time.Second)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: trust.Roots, Intermediates: served, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	view := ev("trust store", "%s", trust.Source)

	if err == nil {
		// Show the trust anchor even when the server did not send it.
		if root := chains[0][len(chains[0])-1]; !slices.ContainsFunc(chain, root.Equal) {
			r.result.Certificates = append(r.result.Certificates,
				certificateInfo(r.scope, len(chain), models.RoleRoot, false, root, now))
		}
		// Windows can fetch or cache intermediates the server never sent.
		if missing := unserved(chains, chain); missing != "" {
			r.add(id, "certificate", title, "", "server does not send an intermediate", &problem{
				severity: models.SeverityHigh, confidence: models.ConfidenceConfirmed,
				explanation: "This host completed the chain itself. Other clients may fail.",
				cause:       "The intermediate is not configured on the server.",
				remediation: "Configure the server to send the full chain.",
			}, view, ev("chain", "supplied locally: %s", missing))
			return
		}
		r.add(id, "certificate", title, models.StatusPass, "trusted from this host's viewpoint", nil, view)
		return
	}

	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		r.add(id, "certificate", title, "", "chain validation failed", &problem{
			severity: models.SeverityHigh, confidence: models.ConfidenceConfirmed,
			explanation: "The served chain did not validate.",
			cause:       "See the validation error.",
			remediation: "Correct the certificate or its issuing chain.",
		}, view, ev("x509", "%v", err))
		return
	}

	top := chain[len(chain)-1]
	// Without --ca-file, an unknown issuer is often just a private CA.
	if trust.Roots == nil {
		privateCA(r, chain, at, view)
		return
	}
	p := &problem{
		severity: models.SeverityHigh, confidence: models.ConfidenceProbable,
		explanation: "No path leads from the served certificate to a trusted root.",
	}
	var msg string
	switch {
	case bytes.Equal(top.RawSubject, top.RawIssuer):
		msg = "issuing CA is not trusted"
		p.confidence = models.ConfidenceConfirmed
		p.cause = "The root or self-signed certificate is absent from the trust store."
		p.remediation = "Install the CA on clients, or use a trusted CA. Verify with --ca-file."
	default:
		msg = "chain incomplete or issuer untrusted"
		p.cause = "Either an intermediate is not served, or the root is untrusted."
		p.remediation = "Serve the full chain and confirm clients trust its root."
	}
	r.add(id, "certificate", title, "", msg, p, view,
		ev("chain", "last served issuer: %s", top.Issuer), ev("x509", "%v", err))
}

// privateCA judges a chain the system store does not know. It fails only a
// chain that is provably broken, never merely a private one.
func privateCA(r *recorder, chain []*x509.Certificate, at time.Time, view models.Evidence) {
	const id, title = "cert.chain", "Certificate chain"
	leaf, top := chain[0], chain[len(chain)-1]
	selfSigned := bytes.Equal(top.RawSubject, top.RawIssuer)
	issuer := ev("chain", "last served issuer: %s", top.Issuer)
	p := &problem{
		severity: models.SeverityWarning, confidence: models.ConfidencePossible,
		explanation: "This host does not know the issuer, so the chain is unverified.",
		cause:       "A private CA whose root is not served, or a missing intermediate.",
		remediation: "Rerun with --ca-file pointing to your root CA certificate.",
	}
	switch {
	case selfSigned && len(chain) == 1:
		p.confidence = models.ConfidenceConfirmed
		p.explanation = "The server certificate is self-signed. Each client must trust it."
		p.cause = "No certificate authority issued it."
		p.remediation = "Issue the certificate from a CA your clients trust."
		r.add(id, "certificate", title, "", "self-signed server certificate", p, view, issuer)
	case selfSigned:
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(top)
		for _, c := range chain[1 : len(chain)-1] {
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			p.severity, p.confidence = models.SeverityHigh, models.ConfidenceConfirmed
			p.explanation = "The served certificates do not form a valid chain."
			p.cause = "Wrong, expired or unrelated CA certificates are served."
			p.remediation = "Correct the certificate or its issuing chain."
			r.add(id, "certificate", title, "", "served chain is broken", p, view, issuer, ev("x509", "%v", err))
			return
		}
		r.add(id, "certificate", title, models.StatusInfo,
			"private CA: chain is valid, this host does not trust the root", nil, view, issuer)
	default:
		r.add(id, "certificate", title, "", "cannot verify: issuer unknown to this host", p, view, issuer)
	}
}

// unserved names an intermediate every verified chain needed but the server
// did not send. It returns "" when some chain uses only served certificates.
func unserved(chains [][]*x509.Certificate, served []*x509.Certificate) string {
	missing := ""
	for _, path := range chains {
		found := ""
		for i := 1; i < len(path)-1; i++ {
			if !slices.ContainsFunc(served, path[i].Equal) {
				found = path[i].Subject.String()
			}
		}
		if found == "" {
			return ""
		}
		missing = found
	}
	return missing
}
