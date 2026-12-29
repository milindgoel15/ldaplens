package checks

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ldaplens-audit/internal/models"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func issue(t *testing.T, parent *ca, tmpl x509.Certificate) *ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber, _ = rand.Int(rand.Reader, big.NewInt(1<<62))
	if tmpl.NotAfter.IsZero() {
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(365*24*time.Hour)
	}
	signer := &ca{&tmpl, key}
	if parent != nil {
		signer = parent
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, signer.cert, &key.PublicKey, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &ca{c, key}
}

func authority(name string) x509.Certificate {
	return x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
}

func server(name string) x509.Certificate {
	return x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
}

// fakeLDAP answers StartTLS and RootDSE. It counts StartTLS requests.
func fakeLDAP(t *testing.T, mode Mode, cfg *tls.Config) (int, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var startTLS atomic.Int32
	// Message ID 1, result success, empty DN and diagnostic.
	ok := func(op byte) []byte {
		return []byte{0x30, 12, 2, 1, 1, op, 7, 0x0a, 1, 0, 4, 0, 4, 0}
	}
	entry := []byte{0x30, 33, 2, 1, 1, 0x64, 28, 4, 0, 0x30, 24, 0x30, 22,
		4, 14, 'n', 'a', 'm', 'i', 'n', 'g', 'C', 'o', 'n', 't', 'e', 'x', 't', 's',
		0x31, 4, 4, 2, 'd', 'c'}
	serve := func(c net.Conn) {
		defer func() { c.Close() }()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if mode == ModeLDAPS {
			c = tls.Server(c, cfg)
		}
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			switch {
			case bytes.Contains(buf[:n], []byte("1.3.6.1.4.1.1466.20037")):
				startTLS.Add(1)
				c.Write(ok(0x78))
				c = tls.Server(c, cfg)
			default:
				c.Write(entry)
				c.Write(ok(0x65))
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, &startTLS
}

func run(t *testing.T, mode Mode, leaf *ca, extra []*ca, root *ca, name string) (map[string]models.Check, *atomic.Int32) {
	t.Helper()
	chain := tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}
	for _, c := range extra {
		chain.Certificate = append(chain.Certificate, c.cert.Raw)
	}
	port, count := fakeLDAP(t, mode, &tls.Config{Certificates: []tls.Certificate{chain}})
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	res, err := Probe{
		Endpoint: Endpoint{Host: "127.0.0.1", ServerName: name, Port: port, Mode: mode},
		Trust:    Trust{Roots: pool, Source: "test"}, Timeout: 3 * time.Second, Now: time.Now,
	}.Collect(context.Background(), models.System{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]models.Check{}
	for _, c := range res.Checks {
		id, _, _ := strings.Cut(c.ID, "@")
		out[id] = c
	}
	return out, count
}

func expect(t *testing.T, got map[string]models.Check, want map[string]models.Status) {
	t.Helper()
	for id, st := range want {
		if got[id].Status != st {
			t.Errorf("%s = %q (%s), want %q", id, got[id].Status, got[id].Message, st)
		}
	}
}

func TestHealthyBothModes(t *testing.T) {
	root := issue(t, nil, authority("root"))
	leaf := issue(t, root, server("dc.test"))
	for _, mode := range []Mode{ModeLDAP, ModeLDAPS} {
		got, startTLS := run(t, mode, leaf, nil, root, "dc.test")
		expect(t, got, map[string]models.Status{
			"tcp.connect": "PASS", "tls.handshake": "PASS", "cert.chain": "PASS",
			"cert.name": "PASS", "cert.validity": "PASS", "ldap.rootdse": "PASS",
			"tls.version.12": "PASS", "tls.version.13": "PASS", "tls.version.10": "PASS",
		})
		if mode == ModeLDAPS && startTLS.Load() != 0 {
			t.Error("StartTLS was sent to an LDAPS endpoint")
		}
		if mode == ModeLDAP && startTLS.Load() == 0 {
			t.Error("StartTLS was never sent")
		}
	}
}

func TestCertificateProblems(t *testing.T) {
	root := issue(t, nil, authority("root"))
	inter := issue(t, root, authority("intermediate"))
	deep := issue(t, inter, server("dc.test"))
	old := server("dc.test")
	old.NotBefore, old.NotAfter = time.Now().Add(-72*time.Hour), time.Now().Add(-24*time.Hour)
	client := server("dc.test")
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}

	got, _ := run(t, ModeLDAPS, issue(t, root, old), nil, root, "dc.test")
	expect(t, got, map[string]models.Status{"cert.validity": "FAIL", "cert.chain": "PASS"})

	got, _ = run(t, ModeLDAPS, deep, []*ca{inter}, root, "other.test")
	expect(t, got, map[string]models.Status{"cert.name": "FAIL", "cert.chain": "PASS"})

	got, _ = run(t, ModeLDAPS, deep, nil, root, "dc.test")
	expect(t, got, map[string]models.Status{"cert.chain": "FAIL"})

	got, _ = run(t, ModeLDAPS, issue(t, root, client), nil, root, "dc.test")
	expect(t, got, map[string]models.Status{"cert.eku": "FAIL"})

	got, _ = run(t, ModeLDAPS, deep, []*ca{inter, root}, issue(t, nil, authority("other")), "dc.test")
	expect(t, got, map[string]models.Status{"cert.chain": "FAIL"})
	if !strings.Contains(got["cert.chain"].Message, "not trusted") {
		t.Error(got["cert.chain"].Message)
	}
}

func TestUnserved(t *testing.T) {
	root := issue(t, nil, authority("root"))
	inter := issue(t, root, authority("intermediate"))
	leaf := issue(t, inter, server("dc.test"))
	path := [][]*x509.Certificate{{leaf.cert, inter.cert, root.cert}}
	if unserved(path, []*x509.Certificate{leaf.cert}) == "" {
		t.Error("missing intermediate not detected")
	}
	if unserved(path, []*x509.Certificate{leaf.cert, inter.cert}) != "" {
		t.Error("false positive")
	}
}

func TestRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	for local, want := range map[bool]models.Status{false: "FAIL", true: "WARNING"} {
		res, _ := Probe{Endpoint: Endpoint{Host: "127.0.0.1", Port: port, Mode: ModeLDAPS, Local: local},
			Timeout: 3 * time.Second, Now: time.Now}.Collect(context.Background(), models.System{})
		if res.Checks[0].Status != want || !strings.Contains(res.Checks[0].Message, "refused") {
			t.Errorf("local=%v: %+v", local, res.Checks[0])
		}
		if res.Checks[1].Status != "SKIPPED" {
			t.Errorf("TLS should be skipped: %+v", res.Checks[1])
		}
	}
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"dc01":              "ldap://dc01:389 ldaps://dc01:636 ldap://dc01:3268 ldaps://dc01:3269",
		"dc01:636":          "ldaps://dc01:636",
		"dc01:3268":         "ldap://dc01:3268",
		"ldaps://dc01":      "ldaps://dc01:636",
		"ldap://dc01:10389": "ldap://dc01:10389",
		"::1":               "ldap://[::1]:389 ldaps://[::1]:636 ldap://[::1]:3268 ldaps://[::1]:3269",
		"ldaps://[::1]:636": "ldaps://[::1]:636",
		"dc01:1234":         "",
		"ldap://u:p@dc01":   "",
		"http://dc01":       "",
		"":                  "",
		"dc01:0":            "",
		"ldap://dc01/dc=x":  "",
	} {
		eps, err := ParseTarget(in)
		var got []string
		for _, e := range eps {
			got = append(got, e.String())
		}
		if strings.Join(got, " ") != want || (want == "") != (err != nil) {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
}

func TestDiscover(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	open := l.Addr().(*net.TCPAddr).Port
	eps := []Endpoint{{Host: "127.0.0.1", Port: open, Mode: ModeLDAP, Auto: true}}
	got := Discover(context.Background(), "127.0.0.1", eps, time.Second, true)
	if len(got.Probe) != 1 || len(got.Result.Findings) != 1 { // open, but no LDAPS
		t.Fatalf("%+v", got)
	}
	l.Close()
	for required, findings := range map[bool]int{true: 1, false: 0} {
		got = Discover(context.Background(), "127.0.0.1", eps, time.Second, required)
		if len(got.Probe) != 0 || len(got.Result.Findings) != findings {
			t.Errorf("required=%v: %+v", required, got)
		}
	}
}

func TestCertificateRoles(t *testing.T) {
	root := issue(t, nil, authority("root"))
	inter := issue(t, root, authority("intermediate"))
	leaf := issue(t, inter, server("dc.test"))
	for _, c := range []struct {
		served []*ca
		want   string
	}{
		{[]*ca{inter, root}, "server+ intermediate+ root+"},
		{[]*ca{inter}, "server+ intermediate+ root-"},
	} {
		chain := []*x509.Certificate{leaf.cert}
		for _, s := range c.served {
			chain = append(chain, s.cert)
		}
		pool := x509.NewCertPool()
		pool.AddCert(root.cert)
		r := &recorder{scope: "x"}
		analyzeChain(r, Endpoint{ServerName: "dc.test"}, chain, Trust{Roots: pool}, time.Now())
		var got []string
		for _, info := range r.result.Certificates {
			mark := "-"
			if info.Served {
				mark = "+"
			}
			got = append(got, info.Role+mark)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("got %v want %s", got, c.want)
		}
	}
}

func TestExpiringIntermediate(t *testing.T) {
	soon := authority("intermediate")
	soon.NotBefore, soon.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(10*24*time.Hour)
	root := issue(t, nil, authority("root"))
	inter := issue(t, root, soon)
	r := &recorder{scope: "x"}
	checkIssuerValidity(r, []*x509.Certificate{inter.cert, root.cert}, time.Now())
	if len(r.result.Findings) != 1 || r.result.Findings[0].Severity != models.SeverityWarning {
		t.Fatalf("%+v", r.result.Findings)
	}
}

func TestPrivateCAWithSystemTrust(t *testing.T) {
	root := issue(t, nil, authority("root"))
	inter := issue(t, root, authority("intermediate"))
	leaf := issue(t, inter, server("dc.test"))
	other := issue(t, nil, authority("other"))
	self := issue(t, nil, server("dc.test"))
	for name, c := range map[string]struct {
		chain []*ca
		want  models.Status
	}{
		"full private chain": {[]*ca{leaf, inter, root}, models.StatusInfo},
		"root not served":    {[]*ca{leaf, inter}, models.StatusWarning},
		"wrong root served":  {[]*ca{leaf, inter, other}, models.StatusFail},
		"self signed":        {[]*ca{self}, models.StatusWarning},
	} {
		var chain []*x509.Certificate
		for _, x := range c.chain {
			chain = append(chain, x.cert)
		}
		r := &recorder{scope: "x"}
		checkTrust(r, chain, Trust{Source: "system"}, time.Now())
		if got := r.result.Checks[0]; got.Status != c.want {
			t.Errorf("%s: %s %s, want %s", name, got.Status, got.Message, c.want)
		}
	}
}
