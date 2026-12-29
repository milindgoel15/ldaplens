package models

import "time"

const (
	SchemaVersion = "1.1"
	ProductName   = "LDAPLens"
)

// Metadata identifies the report.
type Metadata struct {
	Product       string    `json:"product"`
	Version       string    `json:"version"`
	SchemaVersion string    `json:"schema_version"`
	Timestamp     time.Time `json:"timestamp"`
	Deep          bool      `json:"deep"`
	Interrupted   bool      `json:"interrupted"`
}

// Summary counts checks by status.
type Summary struct {
	Passed   int `json:"passed"`
	Failed   int `json:"failed"`
	Warnings int `json:"warnings"`
	Skipped  int `json:"skipped"`
	Info     int `json:"info"`
	Errors   int `json:"errors"`
}

// Report is the common output of every platform.
type Report struct {
	Metadata         Metadata          `json:"metadata"`
	System           System            `json:"system"`
	Summary          Summary           `json:"summary"`
	Checks           []Check           `json:"checks"`
	Certificates     []Certificate     `json:"certificates"`
	Findings         []Finding         `json:"findings"`
	Recommendations  []Recommendation  `json:"recommendations"`
	CollectionErrors []CollectionError `json:"collection_errors"`
}

// NewReport returns a report whose lists serialize as [] rather than null.
func NewReport(version string, now time.Time) *Report {
	return &Report{
		Metadata: Metadata{
			Product:       ProductName,
			Version:       version,
			SchemaVersion: SchemaVersion,
			Timestamp:     now.UTC(),
		},
		System:           System{DirectoryServices: []DirectoryService{}},
		Checks:           []Check{},
		Certificates:     []Certificate{},
		Findings:         []Finding{},
		Recommendations:  []Recommendation{},
		CollectionErrors: []CollectionError{},
	}
}

// Summarize recomputes the summary from the checks.
func (r *Report) Summarize() {
	var s Summary
	for _, c := range r.Checks {
		switch c.Status {
		case StatusPass:
			s.Passed++
		case StatusFail:
			s.Failed++
		case StatusWarning:
			s.Warnings++
		case StatusSkipped:
			s.Skipped++
		case StatusInfo:
			s.Info++
		default:
			s.Errors++
		}
	}
	r.Summary = s
}
