package models

// Status is the outcome of a check.
type Status string

const (
	StatusPass    Status = "PASS"
	StatusFail    Status = "FAIL"
	StatusWarning Status = "WARNING"
	StatusInfo    Status = "INFO"
	StatusSkipped Status = "SKIPPED"
	StatusError   Status = "ERROR"
)

// Valid reports whether s is a known status.
func (s Status) Valid() bool {
	switch s {
	case StatusPass, StatusFail, StatusWarning, StatusInfo, StatusSkipped, StatusError:
		return true
	}
	return false
}

// Severity ranks the impact of a finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityWarning  Severity = "WARNING"
	SeverityInfo     Severity = "INFO"
)

// Confidence states how strongly evidence supports a finding.
type Confidence string

const (
	ConfidenceConfirmed Confidence = "CONFIRMED"
	ConfidenceProbable  Confidence = "PROBABLE"
	ConfidencePossible  Confidence = "POSSIBLE"
)

// Evidence is one observed fact. Source says where it was observed.
type Evidence struct {
	Source string `json:"source"`
	Detail string `json:"detail"`
}

// Check is a single diagnostic result.
type Check struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Category string     `json:"category"`
	Status   Status     `json:"status"`
	Message  string     `json:"message,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
}

// Finding is an analyzed problem. Analysis arrives in a later phase.
type Finding struct {
	ID            string     `json:"id"`
	Title         string     `json:"title"`
	Category      string     `json:"category"`
	Severity      Severity   `json:"severity"`
	Status        Status     `json:"status"`
	Explanation   string     `json:"explanation"`
	Evidence      []Evidence `json:"evidence"`
	LikelyCause   string     `json:"likely_cause"`
	Remediation   string     `json:"remediation"`
	Confidence    Confidence `json:"confidence"`
	RelatedChecks []string   `json:"related_checks"`
}

// Recommendation is a remediation step linked to findings.
type Recommendation struct {
	Text       string   `json:"text"`
	FindingIDs []string `json:"finding_ids"`
}

// CollectionError records a failure to gather data.
type CollectionError struct {
	Collector string `json:"collector"`
	Message   string `json:"message"`
}
