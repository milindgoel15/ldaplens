package platform

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"strconv"
	"strings"

	"ldaplens-audit/internal/models"
)

var (
	slapdBinaries = []string{
		"usr/sbin/slapd", "usr/local/libexec/slapd", "usr/local/sbin/slapd",
		"usr/lib/openldap/slapd", "usr/lib64/openldap/slapd", "opt/symas/lib/slapd",
	}
	slapdConfigs = []string{
		"etc/ldap/slapd.d", "etc/openldap/slapd.d", "etc/ldap/slapd.conf",
		"etc/openldap/slapd.conf", "usr/local/etc/openldap/slapd.d",
		"usr/local/etc/openldap/slapd.conf", "opt/symas/etc/openldap/slapd.d",
	}
	nsSlapdBinaries = []string{"usr/sbin/ns-slapd"}
)

// parseOSRelease reads the os-release(5) KEY=value format.
func parseOSRelease(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[k] = Clean(v)
	}
	return out
}

// probeLinux fills Linux facts from a filesystem rooted at "/".
func probeLinux(root fs.FS, r *Result) {
	readOSRelease(root, r)
	if b, err := fs.ReadFile(root, "proc/sys/kernel/osrelease"); err == nil {
		r.System.KernelVersion = Clean(string(b))
	} else {
		r.addError("kernel version: " + err.Error())
	}

	running, scanned := runningProcesses(root, r)
	add := func(kind string, supported bool, process string, binaries, configs []string) {
		installed := existing(root, binaries, r)
		config := existing(root, configs, r)
		isRunning := running[process]
		// Leftover configuration alone does not prove an installation.
		if len(installed) == 0 && !isRunning {
			if len(config) > 0 {
				r.addError(kind + ": configuration present but no server binary found: " + strings.Join(config, ", "))
			}
			return
		}
		svc := models.DirectoryService{Type: kind, Supported: supported, Evidence: []string{}}
		for _, p := range append(installed, config...) {
			svc.Evidence = append(svc.Evidence, "path exists: "+p)
		}
		if isRunning {
			svc.Evidence = append(svc.Evidence, "running process: "+process)
		}
		if scanned {
			svc.Running = &isRunning
		}
		r.System.DirectoryServices = append(r.System.DirectoryServices, svc)
	}
	add(models.DirOpenLDAP, true, "slapd", slapdBinaries, slapdConfigs)
	add(models.Dir389DS, false, "ns-slapd", nsSlapdBinaries, nil)

	r.System.DirectoryService = primaryService(r.System.DirectoryServices)
	r.System.Environment = models.EnvLinuxNoOpenLDAP
	for _, s := range r.System.DirectoryServices {
		if s.Type == models.DirOpenLDAP {
			r.System.Environment = models.EnvLinuxOpenLDAP
		}
	}
}

func readOSRelease(root fs.FS, r *Result) {
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		f, err := root.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()
		kv := parseOSRelease(f)
		r.System.OSName = kv["PRETTY_NAME"]
		if r.System.OSName == "" {
			r.System.OSName = kv["NAME"]
		}
		r.System.OSVersion = kv["VERSION_ID"]
		return
	}
	r.addError("os-release not readable; distribution unknown")
}

// existing returns the absolute form of each path that exists.
func existing(root fs.FS, paths []string, r *Result) []string {
	var found []string
	for _, p := range paths {
		_, err := fs.Stat(root, p)
		switch {
		case err == nil:
			found = append(found, "/"+p)
		case !errors.Is(err, fs.ErrNotExist):
			r.addError("cannot inspect /" + p + ": " + err.Error())
		}
	}
	return found
}

// runningProcesses returns process names from /proc. The bool is false when
// the process list could not be read, so "not running" cannot be claimed.
func runningProcesses(root fs.FS, r *Result) (map[string]bool, bool) {
	names := map[string]bool{}
	entries, err := fs.ReadDir(root, "proc")
	if err != nil {
		r.addError("process list: " + err.Error())
		return names, false
	}
	seen := false
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := fs.ReadFile(root, "proc/"+e.Name()+"/comm")
		if err != nil {
			continue // process exited or is hidden
		}
		seen = true
		names[strings.TrimSpace(string(b))] = true
	}
	return names, seen
}
