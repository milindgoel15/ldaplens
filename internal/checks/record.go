package checks

import (
	"fmt"

	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/platform"
)

// problem is the analysis attached to a failed or warning check.
type problem struct {
	severity    models.Severity
	confidence  models.Confidence
	explanation string
	cause       string
	remediation string
}

type recorder struct {
	scope    string
	evidence []models.Evidence // added to every check
	result   collectors.Result
}

func ev(source, format string, args ...any) models.Evidence {
	return models.Evidence{Source: source, Detail: platform.Clean(fmt.Sprintf(format, args...))}
}

// add records a check. A non-nil problem also records a finding, and the
// check status then follows its severity.
func (r *recorder) add(id, category, title string, status models.Status, msg string, p *problem, evidence ...models.Evidence) {
	msg = platform.Clean(msg)
	if p != nil {
		status = models.StatusWarning
		if p.severity == models.SeverityHigh || p.severity == models.SeverityCritical {
			status = models.StatusFail
		}
	}
	all := append(append([]models.Evidence{}, r.evidence...), evidence...)
	full := id + "@" + r.scope
	r.result.Checks = append(r.result.Checks, models.Check{
		ID: full, Title: title + " " + r.scope, Category: category,
		Status: status, Message: msg, Evidence: all,
	})
	if p == nil {
		return
	}
	r.result.Findings = append(r.result.Findings, models.Finding{
		ID: full, Title: title + " " + r.scope + ": " + msg, Category: category,
		Severity: p.severity, Status: status, Confidence: p.confidence,
		Explanation: p.explanation, Evidence: all, LikelyCause: p.cause,
		Remediation: p.remediation, RelatedChecks: []string{full},
	})
}
