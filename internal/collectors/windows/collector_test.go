package windows

import (
	"context"
	"strings"
	"testing"
	"time"

	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/sysexec"
)

const fixture = `{"errors":["ciphers: denied"],
"computer":{"domain":"corp.test","domainRole":5,"name":"dc01"},
"ntds":{"status":"Running"},
"ldapPolicy":{"signing":1,"channelBinding":null},
"listeners":[{"address":"0.0.0.0","port":389}],
"protocols":[{"name":"TLS 1.0","enabled":1},{"name":"TLS 1.2","enabled":0},{"name":"TLS 1.3","enabled":4294967295}],
"certificates":[],
"firewallProfiles":[{"name":"Domain","enabled":"True","defaultInbound":"NotConfigured"}],
"firewallRules":[{"name":"LDAP","enabled":"True","action":"Allow","profile":"Any","ports":["389"]}],
"schannelEvents":[{"time":"t","id":36874,"level":2,"message":"failed for CORP\\alice"}],
"directoryEvents":[]}`

func TestCollect(t *testing.T) {
	c := Collector{Now: time.Now, Query: func(context.Context, sysexec.Script) ([]byte, error) {
		return []byte("\ufeff" + fixture), nil
	}}
	res, err := c.Collect(context.Background(), models.System{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]models.Status{}
	for _, check := range res.Checks {
		got[check.ID] = check.Status
		for _, e := range check.Evidence {
			if strings.Contains(e.Detail, "alice") {
				t.Error("account name not redacted")
			}
		}
	}
	for id, want := range map[string]models.Status{
		"service.ntds@dc": "PASS", "config.signing@dc": "WARNING", "config.channel_binding@dc": "INFO",
		"listener.389@dc": "PASS", "listener.636@dc": "INFO",
		"schannel.tls10@dc": "WARNING", "schannel.tls12@dc": "FAIL", "schannel.tls13@dc": "PASS",
		"cert.ldaps_candidate@dc": "FAIL", "firewall.port.389@dc": "PASS", "firewall.port.636@dc": "WARNING",
		"logs.schannel@dc": "WARNING", "logs.directory@dc": "PASS",
	} {
		if got[id] != want {
			t.Errorf("%s = %q, want %q", id, got[id], want)
		}
	}
	if len(res.Errors) != 1 {
		t.Error(res.Errors)
	}
}

func TestMissingDataIsNeverAVerdict(t *testing.T) {
	c := Collector{Now: time.Now, Query: func(context.Context, sysexec.Script) ([]byte, error) {
		return []byte(`{"errors":["everything failed"]}`), nil
	}}
	res, err := c.Collect(context.Background(), models.System{})
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range res.Checks {
		if check.Status != models.StatusSkipped {
			t.Errorf("%s = %s without data", check.ID, check.Status)
		}
	}
}

// Shapes seen from Windows PowerShell 5.1 on a real domain controller.
func TestPowerShell51Shapes(t *testing.T) {
	d, bad, err := decode([]byte(`{"errors":[],"ntds":{},
		"protocols":[{"name":"SSL 2.0","enabled":0,"disabledByDefault":{}}],
		"ciphers":{"value":["A","B"],"Count":2},
		"listeners":"nonsense",
		"ldapPolicy":{"signing":{},"channelBinding":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	if d.NTDS != nil || len(d.Protocols) != 1 || d.Protocols[0].DisabledByDefault != nil ||
		len(d.Ciphers) != 2 || d.Policy.Signing != nil || *d.Policy.ChannelBinding != 1 {
		t.Fatalf("%+v", d)
	}
	if len(bad) != 1 || d.Listeners != nil {
		t.Fatalf("bad section not isolated: %v", bad)
	}
}
