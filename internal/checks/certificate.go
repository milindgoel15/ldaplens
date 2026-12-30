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
func analyzeChain(r *Recorder, ep Endpoint, chain []*x509.Certificate, trust Trust, now time.Time) {
	if len(chain) == 0 {
		r.Add("cert.presented", "certificate", "Certificate", models.StatusError, "no certificate received", nil)
		return
	}
	leaf := chain[0]
	var roles []string
	for i, c := range chain {
		info := certificateInfo(ep.String(), i, roleOf(i, c), true, c, now)
		r.Result.Certificates = append(r.Result.Certificates, info)
		roles = append(roles, info.Role)
	}
	r.Add("cert.presented", "certificate", "Certificate inventory", models.StatusInfo,
		"served: "+strings.Join(roles, ", "), nil)

	checkValidity(r, leaf, now)
	checkIssuerValidity(r, chain[1:], now)
	checkName(r, ep, leaf)
	checkUsage(r, leaf)
	checkStrength(r, chain)
	checkTrust(r, chain, trust, now)
}

func checkValidity(r *Recorder, leaf *x509.Certificate, now time.Time) {
	e := ev("served certificate 0", "valid %s to %s", leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	const id, title = "cert.validity", "Certificate validity"
	renew := "Issue a new certificate and reload it in the directory service."
	switch {
	case now.After(leaf.NotAfter):
		r.Add(id, "certificate", title, "", "certificate has expired", &Problem{
			Severity: models.SeverityCritical, Confidence: models.ConfidenceConfirmed,
			Explanation: "Validating clients will reject the connection.",
			Cause:       "The certificate was not renewed, or the old one is still loaded.",
			Remediation: renew,
		}, e)
	case now.Before(leaf.NotBefore):
		r.Add(id, "certificate", title, "", "certificate is not yet valid", &Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
			Explanation: "Clients will reject the connection until the start date.",
			Cause:       "Wrong clock on this host or the issuing CA.",
			Remediation: "Check time synchronization, then reissue if needed.",
		}, e)
	case leaf.NotAfter.Sub(now) < expiryWarning:
		r.Add(id, "certificate", title, "", "certificate expires within 30 days", &Problem{
			Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
			Explanation: "An outage will follow if it is not replaced.",
			Cause:       "Renewal is due.",
			Remediation: renew,
		}, e)
	default:
		r.Add(id, "certificate", title, models.StatusPass, "within validity period", nil, e)
	}
}

// checkIssuerValidity covers the served CA certificates, not only the leaf.
func checkIssuerValidity(r *Recorder, issuers []*x509.Certificate, now time.Time) {
	for i, c := range issuers {
		left := c.NotAfter.Sub(now)
		if left >= expiryWarning {
			continue
		}
		p := &Problem{
			Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
			Explanation: "Clients may reject chains through an expired CA certificate.",
			Cause:       "The served CA certificate is due for renewal.",
			Remediation: "Renew the CA certificate and serve the new chain.",
		}
		msg := "served CA certificate expires within 30 days"
		if left < 0 {
			p.Severity, msg = models.SeverityHigh, "served CA certificate has expired"
		}
		r.Add(fmt.Sprintf("cert.issuer_validity.%d", i+1), "certificate", "CA certificate validity", "", msg, p,
			ev("served chain", "%s expires %s", c.Subject, c.NotAfter.UTC().Format(time.RFC3339)))
	}
}

func checkName(r *Recorder, ep Endpoint, leaf *x509.Certificate) {
	const id, title = "cert.name", "Certificate name match"
	e := ev("served certificate 0", "checked %q against SAN %s", ep.ServerName, strings.Join(leaf.DNSNames, ", "))
	if err := leaf.VerifyHostname(ep.ServerName); err == nil {
		r.Add(id, "certificate", title, models.StatusPass, "SAN covers "+ep.ServerName, nil, e)
		return
	}
	p := &Problem{
		Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
		Explanation: "Clients using this name will reject the certificate.",
		Cause:       "The SAN list omits the name clients connect with.",
		Remediation: "Reissue the certificate with every client facing name in SAN.",
	}
	if ep.Local {
		p.Severity, p.Confidence = models.SeverityWarning, models.ConfidencePossible
		p.Explanation = "The local hostname is not in SAN. Clients may use another name."
		p.Remediation = "Rerun with --target using the name clients use."
	}
	r.Add(id, "certificate", title, "", "SAN does not cover "+ep.ServerName, p, e)
}

func checkUsage(r *Recorder, leaf *x509.Certificate) {
	const id, title = "cert.eku", "Certificate usage"
	unrestricted := len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0
	if unrestricted || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		r.Add(id, "certificate", title, models.StatusPass, "usable for server authentication", nil)
		return
	}
	r.Add(id, "certificate", title, "", "EKU lacks Server Authentication", &Problem{
		Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
		Explanation: "This certificate is not permitted to identify a server.",
		Cause:       "It was issued from the wrong template.",
		Remediation: "Reissue with the Server Authentication EKU.",
	})
}

func checkStrength(r *Recorder, chain []*x509.Certificate) {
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
		r.Add("cert.strength", "certificate", "Certificate strength", models.StatusPass, "key and signature sizes acceptable", nil)
		return
	}
	r.Add("cert.strength", "certificate", "Certificate strength", "", strings.Join(weak, "; "), &Problem{
		Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
		Explanation: "Weak keys or signatures are rejected by many clients.",
		Cause:       "Old issuance settings.",
		Remediation: "Reissue with RSA 2048 or better and SHA-256.",
	})
}

func checkTrust(r *Recorder, chain []*x509.Certificate, trust Trust, now time.Time) {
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
			r.Result.Certificates = append(r.Result.Certificates,
				certificateInfo(r.scope, len(chain), models.RoleRoot, false, root, now))
		}
		// Windows can fetch or cache intermediates the server never sent.
		if missing := unserved(chains, chain); missing != "" {
			r.Add(id, "certificate", title, "", "server does not send an intermediate", &Problem{
				Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
				Explanation: "This host completed the chain itself. Other clients may fail.",
				Cause:       "The intermediate is not configured on the server.",
				Remediation: "Configure the server to send the full chain.",
			}, view, ev("chain", "supplied locally: %s", missing))
			return
		}
		r.Add(id, "certificate", title, models.StatusPass, "trusted from this host's viewpoint", nil, view)
		return
	}

	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		r.Add(id, "certificate", title, "", "chain validation failed", &Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
			Explanation: "The served chain did not validate.",
			Cause:       "See the validation error.",
			Remediation: "Correct the certificate or its issuing chain.",
		}, view, ev("x509", "%v", err))
		return
	}

	top := chain[len(chain)-1]
	// Without --ca-file, an unknown issuer is often just a private CA.
	if trust.Roots == nil {
		privateCA(r, chain, at, view)
		return
	}
	p := &Problem{
		Severity: models.SeverityHigh, Confidence: models.ConfidenceProbable,
		Explanation: "No path leads from the served certificate to a trusted root.",
	}
	var msg string
	switch {
	case bytes.Equal(top.RawSubject, top.RawIssuer):
		msg = "issuing CA is not trusted"
		p.Confidence = models.ConfidenceConfirmed
		p.Cause = "The root or self-signed certificate is absent from the trust store."
		p.Remediation = "Install the CA on clients, or use a trusted CA. Verify with --ca-file."
	default:
		msg = "chain incomplete or issuer untrusted"
		p.Cause = "Either an intermediate is not served, or the root is untrusted."
		p.Remediation = "Serve the full chain and confirm clients trust its root."
	}
	r.Add(id, "certificate", title, "", msg, p, view,
		ev("chain", "last served issuer: %s", top.Issuer), ev("x509", "%v", err))
}

// privateCA judges a chain the system store does not know. It fails only a
// chain that is provably broken, never merely a private one.
func privateCA(r *Recorder, chain []*x509.Certificate, at time.Time, view models.Evidence) {
	const id, title = "cert.chain", "Certificate chain"
	leaf, top := chain[0], chain[len(chain)-1]
	selfSigned := bytes.Equal(top.RawSubject, top.RawIssuer)
	issuer := ev("chain", "last served issuer: %s", top.Issuer)
	p := &Problem{
		Severity: models.SeverityWarning, Confidence: models.ConfidencePossible,
		Explanation: "This host does not know the issuer, so the chain is unverified.",
		Cause:       "A private CA whose root is not served, or a missing intermediate.",
		Remediation: "Rerun with --ca-file pointing to your root CA certificate.",
	}
	switch {
	case selfSigned && len(chain) == 1:
		p.Confidence = models.ConfidenceConfirmed
		p.Explanation = "The server certificate is self-signed. Each client must trust it."
		p.Cause = "No certificate authority issued it."
		p.Remediation = "Issue the certificate from a CA your clients trust."
		r.Add(id, "certificate", title, "", "self-signed server certificate", p, view, issuer)
	case selfSigned:
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(top)
		for _, c := range chain[1 : len(chain)-1] {
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			p.Severity, p.Confidence = models.SeverityHigh, models.ConfidenceConfirmed
			p.Explanation = "The served certificates do not form a valid chain."
			p.Cause = "Wrong, expired or unrelated CA certificates are served."
			p.Remediation = "Correct the certificate or its issuing chain."
			r.Add(id, "certificate", title, "", "served chain is broken", p, view, issuer, ev("x509", "%v", err))
			return
		}
		r.Add(id, "certificate", title, models.StatusInfo,
			"private CA: chain is valid, this host does not trust the root", nil, view, issuer)
	default:
		r.Add(id, "certificate", title, "", "cannot verify: issuer unknown to this host", p, view, issuer)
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
