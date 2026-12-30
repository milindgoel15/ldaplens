package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/platform"
)

func fake() platform.Result {
	return platform.Result{System: models.System{
		OS: "linux", Architecture: "amd64", DirectoryServices: []models.DirectoryService{},
	}}
}

func TestRunExitCodes(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	out := t.TempDir()
	tests := []struct {
		name string
		ctx  context.Context
		args []string
		want int
	}{
		{"default", context.Background(), []string{"--yes", "--output", out}, exitOK},
		{"plan", context.Background(), []string{"--plan"}, exitOK},
		{"unconfirmed", context.Background(), []string{"--output", out}, exitDeclined},
		{"version", context.Background(), []string{"--version"}, exitOK},
		{"help", context.Background(), []string{"--help"}, exitOK},
		{"html", context.Background(), []string{"--yes", "--format", "html", "--output", out}, exitOK},
		{"bad format", context.Background(), []string{"--format", "pdf"}, exitError},
		{"bad flag", context.Background(), []string{"--nope"}, exitError},
		{"extra arg", context.Background(), []string{"x"}, exitError},
		{"cancelled", cancelled, []string{"--yes", "--output", out}, exitCancelled},
	}
	for _, tc := range tests {
		var stdout, stderr bytes.Buffer
		if got := run(tc.ctx, tc.args, strings.NewReader(""), &stdout, &stderr, fake); got != tc.want {
			t.Errorf("%s: exit %d, want %d: %s", tc.name, got, tc.want, stderr.String())
		}
	}
}

func TestConfirm(t *testing.T) {
	for in, want := range map[string]bool{"y\n": true, "YES\n": true, "n\n": false, "\n": false, "": false} {
		got, _ := confirm(context.Background(), strings.NewReader(in), &bytes.Buffer{})
		if got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}

func TestDeclinedRunsNothing(t *testing.T) {
	called := false
	detect := func() platform.Result { called = true; return fake() }
	var out bytes.Buffer
	run(context.Background(), []string{"--target", "example.invalid"}, strings.NewReader("n\n"), &out, &out, detect)
	if called || strings.Contains(out.String(), "Testing") {
		t.Errorf("work started without consent:\n%s", out.String())
	}
}
