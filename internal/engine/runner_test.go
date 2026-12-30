package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
)

type mock struct {
	name string
	fn   func(context.Context) (collectors.Result, error)
}

func (m mock) Name() string { return m.name }
func (m mock) Collect(ctx context.Context, _ models.System) (collectors.Result, error) {
	return m.fn(ctx)
}

func pass(context.Context) (collectors.Result, error) {
	return collectors.Result{Checks: []models.Check{{ID: "ok", Status: models.StatusPass}}}, nil
}

func TestRunnerIsolatesFailures(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	rep := models.NewReport("t", time.Now())
	Runner{Timeout: 50 * time.Millisecond, Collectors: []collectors.Collector{
		mock{"error", func(context.Context) (collectors.Result, error) {
			return collectors.Result{}, errors.New("denied")
		}},
		mock{"panic", func(context.Context) (collectors.Result, error) { panic("boom") }},
		mock{"hang", func(context.Context) (collectors.Result, error) {
			<-block
			return collectors.Result{}, nil
		}},
		mock{"ok", pass},
	}}.Run(context.Background(), rep)

	if rep.Summary.Errors != 3 || rep.Summary.Passed != 1 || len(rep.CollectionErrors) != 3 {
		t.Fatalf("summary %+v errors %v", rep.Summary, rep.CollectionErrors)
	}
}

func TestRunnerCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep := models.NewReport("t", time.Now())
	Runner{Collectors: []collectors.Collector{mock{"ok", pass}}}.Run(ctx, rep)
	if !rep.Metadata.Interrupted || rep.Summary.Skipped != 1 || rep.Summary.Passed != 0 {
		t.Fatalf("got %+v", rep)
	}
}

func TestEnvironmentChecks(t *testing.T) {
	stopped := false
	got := EnvironmentChecks(models.System{OS: "linux", DirectoryServices: []models.DirectoryService{
		{Type: models.DirOpenLDAP, Supported: true, Running: &stopped},
	}})
	last := got[len(got)-1]
	if last.Status != models.StatusWarning {
		t.Errorf("stopped service: %+v", last)
	}
	for _, c := range append(got, NotInspected("x")...) {
		if !c.Status.Valid() {
			t.Errorf("invalid status in %+v", c)
		}
	}
}
