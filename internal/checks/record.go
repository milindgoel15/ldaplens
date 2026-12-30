package checks

import (
	"fmt"

	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/platform"
)

// problem is the analysis attached to a failed or warning check.
type Problem struct {
	Severity    models.Severity
	Confidence  models.Confidence
	Explanation string
	Cause       string
	Remediation string
}

type Recorder struct {
	scope    string
	evidence []models.Evidence // added to every check
	Result   collectors.Result
}

// NewRecorder returns a recorder whose check IDs end in @scope.
func NewRecorder(scope string) *Recorder { return &Recorder{scope: scope} }

// Ev builds one cleaned evidence item.
func Ev(source, format string, args ...any) models.Evidence { return ev(source, format, args...) }

func ev(source, format string, args ...any) models.Evidence {
	return models.Evidence{Source: source, Detail: platform.Clean(fmt.Sprintf(format, args...))}
}

// add records a check. A non-nil problem also records a finding, and the
// check status then follows its severity.
func (r *Recorder) Add(id, category, title string, status models.Status, msg string, p *Problem, evidence ...models.Evidence) {
	msg = platform.Clean(msg)
	if p != nil {
		status = models.StatusWarning
		if p.Severity == models.SeverityHigh || p.Severity == models.SeverityCritical {
			status = models.StatusFail
		}
	}
	all := append(append([]models.Evidence{}, r.evidence...), evidence...)
	full := id + "@" + r.scope
	r.Result.Checks = append(r.Result.Checks, models.Check{
		ID: full, Title: title + " " + r.scope, Category: category,
		Status: status, Message: msg, Evidence: all,
	})
	if p == nil {
		return
	}
	r.Result.Findings = append(r.Result.Findings, models.Finding{
		ID: full, Title: title + " " + r.scope + ": " + msg, Category: category,
		Severity: p.Severity, Status: status, Confidence: p.Confidence,
		Explanation: p.Explanation, Evidence: all, LikelyCause: p.Cause,
		Remediation: p.Remediation, RelatedChecks: []string{full},
	})
}
