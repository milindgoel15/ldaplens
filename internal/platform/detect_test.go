package platform

import (
	"io/fs"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	"ldaplens-audit/internal/models"
)

func file(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

func baseFS() fstest.MapFS {
	return fstest.MapFS{
		"etc/os-release":            file("PRETTY_NAME=\"Rocky Linux 9.4\"\nVERSION_ID='9.4'\n"),
		"proc/sys/kernel/osrelease": file("5.14.0\n"),
		"proc/1/comm":               file("systemd\n"),
	}
}

func TestProbeLinux(t *testing.T) {
	tests := []struct {
		name    string
		add     map[string]string
		env     models.Environment
		service string
		running bool
	}{
		{"no ldap", nil, models.EnvLinuxNoOpenLDAP, models.DirNone, false},
		{"leftover config", map[string]string{"etc/openldap/slapd.conf": ""}, models.EnvLinuxNoOpenLDAP, models.DirNone, false},
		{"installed stopped", map[string]string{"usr/sbin/slapd": ""}, models.EnvLinuxOpenLDAP, models.DirOpenLDAP, false},
		{"running", map[string]string{"usr/sbin/slapd": "", "proc/42/comm": "slapd\n"}, models.EnvLinuxOpenLDAP, models.DirOpenLDAP, true},
		{"389 ds only", map[string]string{"usr/sbin/ns-slapd": ""}, models.EnvLinuxNoOpenLDAP, models.Dir389DS, false},
		{"both", map[string]string{"usr/sbin/slapd": "", "usr/sbin/ns-slapd": ""}, models.EnvLinuxOpenLDAP, models.DirMultiple, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := baseFS()
			for k, v := range tc.add {
				m[k] = file(v)
			}
			var r Result
			probeLinux(m, &r)
			s := r.System
			if s.Environment != tc.env || s.DirectoryService != tc.service {
				t.Fatalf("got %s/%s", s.Environment, s.DirectoryService)
			}
			if s.OSName != "Rocky Linux 9.4" || s.OSVersion != "9.4" || s.KernelVersion != "5.14.0" {
				t.Fatalf("bad system facts: %+v", s)
			}
			if tc.service == models.DirOpenLDAP {
				got := s.DirectoryServices[0].Running
				if got == nil || *got != tc.running {
					t.Fatalf("running = %v", got)
				}
			}
		})
	}
}

type denyFS struct {
	fstest.MapFS
	deny string
}

func (d denyFS) Stat(name string) (fs.FileInfo, error) {
	if strings.HasPrefix(name, d.deny) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
	}
	return d.MapFS.Stat(name)
}

func TestProbeLinuxPermissionDenied(t *testing.T) {
	var r Result
	probeLinux(denyFS{baseFS(), "etc/ldap"}, &r)
	if len(r.Errors) == 0 {
		t.Fatal("permission error was not recorded")
	}
}

func TestProbeLinuxEmptyHost(t *testing.T) {
	var r Result
	probeLinux(fstest.MapFS{}, &r)
	if r.System.Environment != models.EnvLinuxNoOpenLDAP || len(r.Errors) == 0 {
		t.Fatalf("unexpected: %+v", r)
	}
}

func TestClassifyWindows(t *testing.T) {
	for productType, want := range map[string]models.Environment{
		"LanmanNT": models.EnvWindowsDC,
		"ServerNT": models.EnvWindowsNoADDS,
		"WinNT":    models.EnvUnsupported,
		"":         models.EnvUnsupported,
	} {
		var r Result
		classifyWindows(windowsFacts{ProductType: productType, ProcessorEnv: "ARM64"}, &r)
		if r.System.Environment != want || r.System.NativeArchitecture != "arm64" {
			t.Errorf("%q: got %+v", productType, r.System)
		}
		if (productType == "") != (len(r.Errors) == 1) {
			t.Errorf("%q: errors %v", productType, r.Errors)
		}
	}
}

func TestWindowsFQDN(t *testing.T) {
	r := Result{System: models.System{Hostname: "DC01"}}
	classifyWindows(windowsFacts{ProductType: "LanmanNT", DNSDomain: "admin.com"}, &r)
	if r.System.FQDN != "dc01.admin.com" {
		t.Errorf("%q", r.System.FQDN)
	}
}

func TestCleanAndDetect(t *testing.T) {
	if got := Clean("a\x1b[31m\u202eb\n"); got != "a[31mb" {
		t.Errorf("Clean = %q", got)
	}
	if got := len(Clean(strings.Repeat("x", 1000))); got != maxFieldLen {
		t.Errorf("length = %d", got)
	}
	s := Detect().System
	if s.OS != runtime.GOOS || s.Architecture != runtime.GOARCH || s.DirectoryServices == nil {
		t.Errorf("unexpected: %+v", s)
	}
}
