// Package engine runs collectors and assembles the report.
package engine

import (
	"context"
	"fmt"
	"time"

	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
)

// DefaultTimeout bounds each collector.
const DefaultTimeout = 30 * time.Second

// Runner executes collectors one at a time.
type Runner struct {
	Collectors []collectors.Collector
	Timeout    time.Duration
}

// Run appends collector output to rep. A failing, panicking or hung collector
// never prevents the report from being produced.
func (r Runner) Run(ctx context.Context, rep *models.Report) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	for _, c := range r.Collectors {
		if ctx.Err() != nil {
			rep.Checks = append(rep.Checks, models.Check{
				ID: "collector." + c.Name(), Title: c.Name(), Category: "collection",
				Status: models.StatusSkipped, Message: "audit cancelled",
			})
			continue
		}
		res, err := runOne(ctx, c, rep.System, timeout)
		rep.Checks = append(rep.Checks, res.Checks...)
		rep.Findings = append(rep.Findings, res.Findings...)
		rep.Certificates = append(rep.Certificates, res.Certificates...)
		rep.CollectionErrors = append(rep.CollectionErrors, res.Errors...)
		if err != nil {
			rep.CollectionErrors = append(rep.CollectionErrors,
				models.CollectionError{Collector: c.Name(), Message: err.Error()})
			rep.Checks = append(rep.Checks, models.Check{
				ID: "collector." + c.Name(), Title: c.Name(), Category: "collection",
				Status: models.StatusError, Message: err.Error(),
			})
		}
	}
	rep.Metadata.Interrupted = ctx.Err() != nil
	rep.Summarize()
}

// runOne abandons a collector that ignores its context. The goroutine ends
// when the process exits, which is acceptable for a run-and-exit tool.
func runOne(parent context.Context, c collectors.Collector, sys models.System, timeout time.Duration) (collectors.Result, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	type outcome struct {
		res collectors.Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		var o outcome
		defer func() {
			if p := recover(); p != nil {
				o.err = fmt.Errorf("collector panicked: %v", p)
			}
			done <- o
		}()
		o.res, o.err = c.Collect(ctx, sys)
	}()

	select {
	case o := <-done:
		return o.res, o.err
	case <-ctx.Done():
		return collectors.Result{}, fmt.Errorf("collector stopped: %w", ctx.Err())
	}
}
