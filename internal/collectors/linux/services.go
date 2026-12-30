package linux

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"ldaplens-audit/internal/checks"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/sysexec"
)

func firstLine(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return line
}

func (r *run) service() {
	rec := checks.NewRecorder("slapd")
	defer func() { r.add(rec) }()

	if out, err := r.Exec(r.ctx, sysexec.SlapdVersion); len(out) > 0 {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "OpenLDAP") {
				rec.Add("service.version", "service", "OpenLDAP version", models.StatusInfo, strings.TrimSpace(line), nil)
				break
			}
		}
	} else if err != nil {
		r.fail("slapd version", err)
	}

	state, err := r.Exec(r.ctx, sysexec.ServiceActive)
	active := firstLine(state)
	switch {
	case active == "active":
		rec.Add("service.active", "service", "Service state", models.StatusPass, "active", nil)
	case r.pid != "":
		rec.Add("service.active", "service", "Service state", models.StatusInfo, "process running, not reported active by systemd", nil)
	case active == "inactive" || active == "failed":
		rec.Add("service.active", "service", "Service state", "", "slapd is "+active, &checks.Problem{
			Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
			Explanation: "The directory service is not running.",
			Cause:       "Stopped by an administrator, or it failed to start.",
			Remediation: "Review journalctl -u slapd, then start the service.",
		})
	default:
		if err == nil {
			err = errors.New("unexpected state " + active)
		}
		rec.Add("service.active", "service", "Service state", models.StatusSkipped, "could not be determined", nil)
		r.fail("service state", err)
	}
	if out, _ := r.Exec(r.ctx, sysexec.ServiceEnabled); firstLine(out) == "disabled" {
		rec.Add("service.enabled", "service", "Start at boot", "", "service is disabled", &checks.Problem{
			Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
			Explanation: "The service will not start after a reboot.",
			Cause:       "The unit is not enabled.",
			Remediation: "Enable slapd if it should run at boot.",
		})
	}
	if r.pid != "" {
		rec.Add("service.arguments", "service", "Start arguments", models.StatusInfo, strings.Join(r.args, " "), nil)
		if maps, err := r.read("/proc/" + r.pid + "/maps"); err == nil {
			lib := "not identified"
			if bytes.Contains(maps, []byte("libgnutls")) {
				lib = "GnuTLS"
			} else if bytes.Contains(maps, []byte("libssl")) {
				lib = "OpenSSL"
			}
			rec.Add("service.tls_library", "service", "TLS library", models.StatusInfo, lib, nil)
		}
	}
}

type listener struct {
	ip   net.IP
	port int
}

// parseProcNet reads /proc/net/tcp or tcp6 and returns listening sockets.
func parseProcNet(b []byte) []listener {
	var out []listener
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		addr, portHex, ok := strings.Cut(f[1], ":")
		port, err := strconv.ParseUint(portHex, 16, 16)
		raw, err2 := hex.DecodeString(addr)
		if !ok || err != nil || err2 != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		for i := 0; i < len(raw); i += 4 { // words are little endian
			slices.Reverse(raw[i : i+4])
		}
		out = append(out, listener{net.IP(raw), int(port)})
	}
	return out
}

// declaredPorts reads the ports from slapd's -h URL list.
func declaredPorts(urls string) []int {
	var out []int
	for _, raw := range strings.Fields(urls) {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		port := 0
		switch u.Scheme {
		case "ldap":
			port = 389
		case "ldaps":
			port = 636
		default:
			continue
		}
		if p, err := strconv.Atoi(u.Port()); err == nil {
			port = p
		}
		out = append(out, port)
	}
	return out
}

func (r *run) listeners() {
	rec := checks.NewRecorder("local")
	defer func() { r.add(rec) }()

	declared := declaredPorts(r.flag("-h"))
	if len(declared) > 0 {
		r.ports = declared
	}
	var all []listener
	read := false
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if b, err := r.read(p); err == nil {
			read = true
			all = append(all, parseProcNet(b)...)
		}
	}
	if !read {
		rec.Add("listeners", "listeners", "Listeners", models.StatusSkipped, "socket table not readable", nil)
		return
	}
	interesting := append([]int{389, 636, 3268, 3269}, declared...)
	slices.Sort(interesting)
	for _, port := range slices.Compact(interesting) {
		var addrs []string
		loopbackOnly := true
		for _, l := range all {
			if l.port == port {
				addrs = append(addrs, l.ip.String())
				loopbackOnly = loopbackOnly && l.ip.IsLoopback()
			}
		}
		id, title := fmt.Sprintf("listener.%d", port), fmt.Sprintf("Listener %d", port)
		switch {
		case len(addrs) > 0 && loopbackOnly:
			rec.Add(id, "listeners", title, "", "listening on loopback only", &checks.Problem{
				Severity: models.SeverityWarning, Confidence: models.ConfidenceConfirmed,
				Explanation: "Remote clients cannot reach this port.",
				Cause:       "slapd is bound to a loopback address.",
				Remediation: "Adjust the -h listener URLs if remote access is needed.",
			}, checks.Ev("socket table", "%s", strings.Join(addrs, ", ")))
		case len(addrs) > 0:
			rec.Add(id, "listeners", title, models.StatusPass, "listening on "+strings.Join(addrs, ", "), nil)
		case slices.Contains(declared, port):
			rec.Add(id, "listeners", title, "", "configured but not listening", &checks.Problem{
				Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
				Explanation: "slapd was started with this port but nothing listens.",
				Cause:       "The listener failed to open.",
				Remediation: "Check the slapd logs for bind errors.",
			})
		}
	}
}
