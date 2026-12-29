// Package collectors defines the contract for data collectors.
package collectors

import (
	"context"

	"ldaplens-audit/internal/models"
)

// Result is what one collector produced. Partial results are valid.
type Result struct {
	Checks   []models.Check
	Findings []models.Finding
	Errors   []models.CollectionError

	Certificates []models.Certificate
}

// Collector gathers read-only data. Implementations must honor ctx and
// must not modify the host.
type Collector interface {
	Name() string
	Collect(ctx context.Context, sys models.System) (Result, error)
}
