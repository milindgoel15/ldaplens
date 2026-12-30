// Package sysexec is the only place that starts processes. Every command and
// argument is a constant below. No caller can supply program or argument text.
package sysexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Command identifies one allowed read-only command.
type Command int

const (
	SlapdVersion Command = iota
	ServiceActive
	ServiceEnabled
	Journal24h
	Journal7d
	FirewalldState
	FirewalldZone
	NftRuleset
	IptablesRules
)

type spec struct {
	paths []string
	args  []string
}

var table = map[Command]spec{
	SlapdVersion:   {[]string{"/usr/sbin/slapd", "/usr/local/libexec/slapd", "/usr/lib64/openldap/slapd", "/opt/symas/lib/slapd"}, []string{"-VV"}},
	ServiceActive:  {[]string{"/usr/bin/systemctl", "/bin/systemctl"}, []string{"is-active", "slapd.service"}},
	ServiceEnabled: {[]string{"/usr/bin/systemctl", "/bin/systemctl"}, []string{"is-enabled", "slapd.service"}},
	Journal24h:     {[]string{"/usr/bin/journalctl", "/bin/journalctl"}, []string{"-u", "slapd.service", "--since", "-24h", "-n", "500", "--no-pager", "-o", "short-iso", "-q"}},
	Journal7d:      {[]string{"/usr/bin/journalctl", "/bin/journalctl"}, []string{"-u", "slapd.service", "--since", "-7d", "-n", "3000", "--no-pager", "-o", "short-iso", "-q"}},
	FirewalldState: {[]string{"/usr/bin/firewall-cmd"}, []string{"--state"}},
	FirewalldZone:  {[]string{"/usr/bin/firewall-cmd"}, []string{"--list-all"}},
	NftRuleset:     {[]string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}, []string{"list", "ruleset"}},
	IptablesRules:  {[]string{"/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"}, []string{"-S"}},
}

// ErrNotFound means the program is not installed.
var ErrNotFound = errors.New("command not installed")

const maxOutput = 4 << 20

// Describe returns the command line, for notices and documentation.
func Describe(c Command) string {
	s := table[c]
	return strings.Join(append([]string{filepath.Base(s.paths[0])}, s.args...), " ")
}

// Run executes c and returns combined output. Output is kept on failure.
func Run(ctx context.Context, c Command) ([]byte, error) {
	s, ok := table[c]
	if !ok {
		return nil, errors.New("unknown command")
	}
	for _, p := range s.paths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return run(ctx, p, s.args, nil, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"})
		}
	}
	return nil, ErrNotFound
}

// PowerShell runs a script shipped inside this program, passed on stdin.
// systemRoot comes from the registry, never from the environment.
func PowerShell(ctx context.Context, systemRoot string, script Script) ([]byte, error) {
	if runtime.GOOS != "windows" || !filepath.IsAbs(systemRoot) {
		return nil, ErrNotFound
	}
	p := filepath.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	return run(ctx, p, []string{"-NoProfile", "-NonInteractive", "-Command",
		"& ([scriptblock]::Create([Console]::In.ReadToEnd()))"}, strings.NewReader(string(script)), nil)
}

// Script is PowerShell source. Only embedded files should be converted to it;
// the policy test limits who may call PowerShell.
type Script string

type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.Len(); room > 0 {
		c.Buffer.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func run(ctx context.Context, path string, args []string, stdin io.Reader, env []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	var out, errOut capped
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = stdin, &out, &errOut, env
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if stdin == nil {
		out.Write(errOut.Bytes())
	}
	if err != nil {
		return out.Bytes(), fmt.Errorf("%s: %w: %.200s", filepath.Base(path), err, errOut.String())
	}
	return out.Bytes(), nil
}
