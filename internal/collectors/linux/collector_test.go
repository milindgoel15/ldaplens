package linux

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/sysexec"
)

func statuses(res collectors.Result) map[string]models.Status {
	out := map[string]models.Status{}
	for _, c := range res.Checks {
		out[c.ID] = c.Status
	}
	return out
}

func TestParsersKeepOnlyWantedSettings(t *testing.T) {
	got := parseLDIF([]byte("dn: cn=config\nolcTLSCertificateFile: /etc/a\n  .pem\nolcRootPW: {SSHA}topsecret\nolcTLSCipherSuite:: SElHSA==\n"))
	if got["certificate"] != "/etc/a .pem" && got["certificate"] != "/etc/a.pem" {
		t.Errorf("certificate %q", got["certificate"])
	}
	if got["ciphers"] != "HIGH" || len(got) != 2 {
		t.Errorf("%v", got)
	}
	conf := parseSlapdConf([]byte("# x\nrootpw topsecret\nTLSCertificateKeyFile \"/k.pem\"\n"))
	if conf["key"] != "/k.pem" || len(conf) != 1 {
		t.Errorf("%v", conf)
	}
}

func TestProcNetAndPorts(t *testing.T) {
	b := []byte("  sl  local_address rem st\n   0: 0100007F:0185 00000000:0000 0A\n   1: 00000000:027C 00000000:0000 0A\n   2: 0100007F:0001 00000000:0000 01\n")
	got := parseProcNet(b)
	if len(got) != 2 || got[0].port != 389 || !got[0].ip.IsLoopback() || got[1].port != 636 {
		t.Fatalf("%+v", got)
	}
	if p := declaredPorts("ldap://:1389/ ldapi:/// ldaps:///"); !slices.Equal(p, []int{1389, 636}) {
		t.Errorf("%v", p)
	}
}

func TestCollect(t *testing.T) {
	root := fstest.MapFS{
		"etc/ldap/slapd.d/cn=config.ldif": {Data: []byte("olcTLSCertificateFile: /c.pem\nolcTLSCertificateKeyFile: /k.pem\nolcTLSProtocolMin: 3.1\nolcRootPW: topsecret\n")},
		"c.pem":                           {Data: []byte("not a certificate")},
		"k.pem":                           {Data: []byte("KEYMATERIAL"), Mode: 0o644},
		"proc/net/tcp":                    {Data: []byte("h\n 0: 0100007F:0185 00000000:0000 0A\n")},
		"etc/ufw/ufw.conf":                {Data: []byte("# x\nENABLED=yes\n")},
		"etc/default/ufw":                 {Data: []byte(`DEFAULT_INPUT_POLICY="DROP"`)},
		"etc/ufw/user.rules":              {Data: []byte("### tuple ### allow tcp 389 0.0.0.0/0 any 0.0.0.0/0 in\n")},
	}
	var ran []sysexec.Command
	c := Collector{Root: root, Now: time.Now, Exec: func(_ context.Context, cmd sysexec.Command) ([]byte, error) {
		ran = append(ran, cmd)
		switch cmd {
		case sysexec.ServiceActive:
			return []byte("inactive\n"), errors.New("exit 3")
		case sysexec.Journal24h:
			return []byte("t slapd: conn=1 TLS negotiation failure\nt slapd: bind error uid=alice,dc=x password=hunter2\n"), nil
		}
		return nil, sysexec.ErrNotFound
	}}
	res, err := c.Collect(context.Background(), models.System{})
	if err != nil {
		t.Fatal(err)
	}
	got := statuses(res)
	for id, want := range map[string]models.Status{
		"service.active@slapd":          models.StatusFail,
		"listener.389@local":            models.StatusWarning, // loopback only
		"config.protocol_floor@config":  models.StatusWarning,
		"config.key_permissions@config": models.StatusFail,
		"config.cert_file@config":       models.StatusFail,
		"firewall.ufw@local":            models.StatusWarning,
		"logs.journal@slapd":            models.StatusWarning,
	} {
		if got[id] != want {
			t.Errorf("%s = %q, want %q", id, got[id], want)
		}
	}
	var all strings.Builder
	for _, check := range res.Checks {
		all.WriteString(check.Message)
		for _, e := range check.Evidence {
			all.WriteString(e.Detail)
		}
	}
	for _, secret := range []string{"topsecret", "hunter2", "alice", "KEYMATERIAL"} {
		if strings.Contains(all.String(), secret) {
			t.Errorf("leaked %q", secret)
		}
	}

	c.SkipLogs, ran = true, nil
	c.Collect(context.Background(), models.System{})
	if slices.Contains(ran, sysexec.Journal24h) || slices.Contains(ran, sysexec.Journal7d) {
		t.Error("logs read despite SkipLogs")
	}
}
