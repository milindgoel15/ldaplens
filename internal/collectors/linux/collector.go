// Package linux inspects an OpenLDAP server. It reads files and runs the fixed
// commands in sysexec. It never writes.
package linux

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"ldaplens-audit/internal/checks"
	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/sysexec"
)

const maxFile = 4 << 20

// Collector inspects the local OpenLDAP installation.
type Collector struct {
	Root     fs.FS // filesystem rooted at "/"
	Exec     func(context.Context, sysexec.Command) ([]byte, error)
	Deep     bool
	SkipLogs bool
	CheckKey bool // read the private key in memory to compare public keys
	Now      func() time.Time
}

// New returns a collector for the running host.
func New() Collector {
	return Collector{Root: os.DirFS("/"), Exec: sysexec.Run, Now: time.Now}
}

func (Collector) Name() string { return "openldap" }

type run struct {
	Collector
	ctx   context.Context
	out   collectors.Result
	pid   string
	args  []string // slapd command line
	ports []int    // ports slapd should serve
}

func (c Collector) Collect(ctx context.Context, sys models.System) (collectors.Result, error) {
	r := &run{Collector: c, ctx: ctx, ports: []int{389, 636}}
	r.findProcess()
	for _, step := range []func(){r.service, r.listeners, r.configuration, r.firewall, r.logs} {
		if ctx.Err() != nil {
			break
		}
		step()
	}
	return r.out, ctx.Err()
}

func (r *run) add(rec *checks.Recorder) {
	r.out.Checks = append(r.out.Checks, rec.Result.Checks...)
	r.out.Findings = append(r.out.Findings, rec.Result.Findings...)
	r.out.Certificates = append(r.out.Certificates, rec.Result.Certificates...)
}

func (r *run) fail(what string, err error) {
	r.out.Errors = append(r.out.Errors, models.CollectionError{
		Collector: "openldap", Message: what + ": " + err.Error(),
	})
}

// read returns the content of a regular file. path is absolute.
func (r *run) read(path string) ([]byte, error) {
	name := strings.TrimPrefix(path, "/")
	info, err := fs.Stat(r.Root, name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := r.Root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxFile))
}

func (r *run) findProcess() {
	entries, err := fs.ReadDir(r.Root, "proc")
	if err != nil {
		r.fail("process list", err)
		return
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := r.read("/proc/" + e.Name() + "/comm")
		// /proc files report size 0 but are regular.
		if err != nil || strings.TrimSpace(string(b)) != "slapd" {
			continue
		}
		r.pid = e.Name()
		if cl, err := r.read("/proc/" + r.pid + "/cmdline"); err == nil {
			r.args = strings.Split(strings.TrimRight(string(cl), "\x00"), "\x00")
		}
		return
	}
}

// flag returns the value following a slapd command line option.
func (r *run) flag(name string) string {
	for i := 1; i < len(r.args)-1; i++ {
		if r.args[i] == name {
			return r.args[i+1]
		}
	}
	return ""
}
