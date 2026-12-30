package linux

import (
	"regexp"
	"strings"

	"ldaplens-audit/internal/checks"
	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/models"
	"ldaplens-audit/internal/sysexec"
)

var (
	logInteresting = regexp.MustCompile(`(?i)tls|ssl|certificate|error|fail|refused|denied`)
	logTLSFailure  = regexp.MustCompile(`(?i)tls negotiation failure|tls:? .*(error|fail|can't)|unknown ca|bad certificate|main: TLS init`)
)

const maxLogLines = 30

func (r *run) logs() {
	rec := checks.NewRecorder("slapd")
	defer func() { r.add(rec) }()
	if r.SkipLogs {
		rec.Add("logs.journal", "logs", "Service log", models.StatusSkipped, "excluded with --no-logs", nil)
		return
	}
	cmd, window := sysexec.Journal24h, "24 hours"
	if r.Deep {
		cmd, window = sysexec.Journal7d, "7 days"
	}
	out, err := r.Exec(r.ctx, cmd)
	if err != nil {
		rec.Add("logs.journal", "logs", "Service log", models.StatusSkipped, "journal not available", nil)
		r.fail("journal", err)
		return
	}
	var matched []string
	failures := 0
	for _, line := range strings.Split(string(out), "\n") {
		if logInteresting.MatchString(line) {
			matched = append(matched, line)
		}
		if logTLSFailure.MatchString(line) {
			failures++
		}
	}
	var evidence []models.Evidence
	for _, l := range matched[max(0, len(matched)-maxLogLines):] {
		evidence = append(evidence, checks.Ev("journal", "%s", collectors.Redact(l)))
	}
	if failures == 0 {
		rec.Add("logs.journal", "logs", "Service log", models.StatusInfo, "no TLS failures seen in "+window, nil, evidence...)
		return
	}
	rec.Add("logs.journal", "logs", "Service log", "", "TLS failures logged in the last "+window, &checks.Problem{
		Severity: models.SeverityWarning, Confidence: models.ConfidencePossible,
		Explanation: "Some TLS sessions failed. This audit's own probes may appear.",
		Cause:       "Client trust, protocol or certificate problems.",
		Remediation: "Compare log times and client addresses with affected clients.",
	}, evidence...)
}
