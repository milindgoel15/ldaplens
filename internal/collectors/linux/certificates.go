package linux

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"strconv"
	"strings"

	"ldaplens-audit/internal/checks"
	"ldaplens-audit/internal/models"
)

// parseCerts keeps CERTIFICATE blocks only. Any other block is ignored.
func parseCerts(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for len(out) < 16 {
		block, rest := pem.Decode(b)
		if block == nil {
			break
		}
		b = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func (r *run) loadConfig() (map[string]string, string, bool) {
	type source struct {
		path  string
		parse func([]byte) map[string]string
	}
	var list []source
	ldif := func(dir string) source { return source{strings.TrimSuffix(dir, "/") + "/cn=config.ldif", parseLDIF} }
	// The running process says which configuration it uses.
	switch {
	case r.flag("-F") != "":
		list = []source{ldif(r.flag("-F"))}
	case r.flag("-f") != "":
		list = []source{{r.flag("-f"), parseSlapdConf}}
	default:
		for _, d := range []string{"/etc/ldap", "/etc/openldap", "/usr/local/etc/openldap", "/opt/symas/etc/openldap"} {
			list = append(list, ldif(d+"/slapd.d"), source{d + "/slapd.conf", parseSlapdConf})
		}
	}
	for _, s := range list {
		b, err := r.read(s.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			r.fail("configuration "+s.path, err)
			return nil, s.path, false
		}
		return s.parse(b), s.path, true
	}
	return nil, "", false
}

func (r *run) configuration() {
	rec := checks.NewRecorder("config")
	defer func() { r.add(rec) }()

	cfg, path, ok := r.loadConfig()
	if !ok {
		rec.Add("config.read", "config", "OpenLDAP configuration", models.StatusSkipped,
			"not readable; run with sudo to inspect", nil)
		return
	}
	rec.Add("config.read", "config", "OpenLDAP configuration", models.StatusInfo, "read "+path, nil)
	for _, k := range []string{"certificate", "key", "ca", "capath", "ciphers", "protocolmin", "verifyclient", "security"} {
		if v := cfg[k]; v != "" {
			rec.Add("config."+k, "config", "Setting "+k, models.StatusInfo, v, nil)
		}
	}

	if cfg["certificate"] == "" || cfg["key"] == "" {
		rec.Add("config.tls", "config", "Server TLS", "", "no TLS certificate and key configured", &checks.Problem{
			Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
			Explanation: "StartTLS and LDAPS cannot work without them.",
			Cause:       "TLS was never configured.",
			Remediation: "Set olcTLSCertificateFile and olcTLSCertificateKeyFile.",
		}, checks.Ev("configuration", "%s", path))
		return
	}
	if v, err := strconv.ParseFloat(cfg["protocolmin"], 64); cfg["protocolmin"] != "" && err == nil && v < 3.3 {
		rec.Add("config.protocol_floor", "config", "Minimum TLS version", "", "TLSProtocolMin allows below TLS 1.2", &checks.Problem{
			Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
			Explanation: "Old protocols are permitted by configuration.",
			Cause:       "TLSProtocolMin is " + cfg["protocolmin"] + ".",
			Remediation: "Set olcTLSProtocolMin to 3.3.",
		})
	}
	if v := strings.ToLower(cfg["verifyclient"]); v == "demand" || v == "hard" || v == "true" {
		rec.Add("config.client_cert", "config", "Client certificates", "", "clients must present a certificate", &checks.Problem{
			Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
			Explanation: "Clients without a certificate fail the handshake.",
			Cause:       "TLSVerifyClient is " + v + ".",
			Remediation: "Keep only if every client has a certificate.",
		})
	}
	r.keyFile(rec, cfg["key"])
	r.certFiles(rec, cfg)
}

func (r *run) keyFile(rec *checks.Recorder, path string) {
	info, err := fs.Stat(r.Root, strings.TrimPrefix(path, "/"))
	if errors.Is(err, fs.ErrNotExist) {
		rec.Add("config.key_file", "config", "Private key file", "", "configured key file is missing", &checks.Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
			Explanation: "slapd cannot use TLS without the key.",
			Cause:       "Wrong path, or the file was moved.",
			Remediation: "Correct olcTLSCertificateKeyFile.",
		}, checks.Ev("filesystem", "%s", path))
		return
	}
	if err != nil {
		r.fail("key file status", err)
		return
	}
	mode := info.Mode().Perm()
	e := checks.Ev("filesystem", "%s mode %04o, contents not opened", path, mode)
	if mode&0o007 != 0 {
		rec.Add("config.key_permissions", "config", "Private key permissions", "", "key is accessible to all users", &checks.Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
			Explanation: "Any local user may be able to copy the key.",
			Cause:       "File permissions are too open.",
			Remediation: "Restrict the key to mode 0640 or 0600. Consider reissuing it.",
		}, e)
		return
	}
	rec.Add("config.key_permissions", "config", "Private key permissions", models.StatusPass, "not world accessible", nil, e)
}

func (r *run) certFiles(rec *checks.Recorder, cfg map[string]string) {
	path := cfg["certificate"]
	b, err := r.read(path)
	if err != nil {
		rec.Add("config.cert_file", "config", "Certificate file", "", "configured certificate cannot be read", &checks.Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceProbable,
			Explanation: "The certificate slapd needs is unavailable.",
			Cause:       "Missing file or insufficient permission.",
			Remediation: "Check the path and permissions.",
		}, checks.Ev("filesystem", "%s: %v", path, err))
		return
	}
	chain := parseCerts(b)
	if len(chain) == 0 {
		rec.Add("config.cert_file", "config", "Certificate file", "", "no PEM certificate in file", &checks.Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
			Explanation: "slapd cannot load this file as a certificate.",
			Cause:       "Wrong file or wrong format.",
			Remediation: "Provide a PEM encoded certificate.",
		}, checks.Ev("filesystem", "%s", path))
		return
	}
	if r.CheckKey {
		r.keyMatch(rec, b, cfg["key"])
	}
	if ca := cfg["ca"]; ca != "" {
		cab, err := r.read(ca)
		if err != nil {
			r.fail("CA file", err)
		}
		// Add only issuers of this chain, not the whole bundle.
		pool := parseCerts(cab)
		for range pool {
			top := chain[len(chain)-1]
			if string(top.RawIssuer) == string(top.RawSubject) {
				break
			}
			for _, c := range pool {
				if top.CheckSignatureFrom(c) == nil {
					chain = append(chain, c)
					break
				}
			}
		}
	}
	checks.AnalyzeStored(rec, "file:"+path, "", chain, r.Now())
}

// keyMatch compares public keys. The key stays in memory and is never recorded.
func (r *run) keyMatch(rec *checks.Recorder, certPEM []byte, keyPath string) {
	key, err := r.read(keyPath)
	if err != nil {
		r.fail("key match", errors.New("key not readable"))
		return
	}
	defer clear(key)
	if _, err := tls.X509KeyPair(certPEM, key); err != nil {
		rec.Add("config.key_match", "config", "Certificate and key match", "", "certificate and key do not form a usable pair", &checks.Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceProbable,
			Explanation: "slapd cannot complete TLS handshakes with this pair.",
			Cause:       "Mismatched files, or an encrypted or unsupported key.",
			Remediation: "Install the key that belongs to this certificate.",
		})
		return
	}
	rec.Add("config.key_match", "config", "Certificate and key match", models.StatusPass, "public keys match", nil)
}
