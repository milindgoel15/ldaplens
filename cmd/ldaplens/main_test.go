package main

import (
	"bytes"
	"context"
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
		{"default", context.Background(), []string{"--output", out}, exitOK},
		{"version", context.Background(), []string{"--version"}, exitOK},
		{"help", context.Background(), []string{"--help"}, exitOK},
		{"html", context.Background(), []string{"--format", "html"}, exitError},
		{"bad flag", context.Background(), []string{"--nope"}, exitError},
		{"extra arg", context.Background(), []string{"x"}, exitError},
		{"cancelled", cancelled, []string{"--output", out}, exitCancelled},
	}
	for _, tc := range tests {
		var stdout, stderr bytes.Buffer
		if got := run(tc.ctx, tc.args, &stdout, &stderr, fake); got != tc.want {
			t.Errorf("%s: exit %d, want %d: %s", tc.name, got, tc.want, stderr.String())
		}
	}
}
