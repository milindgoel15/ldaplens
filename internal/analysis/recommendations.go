// Package analysis orders findings and derives recommendations.
package analysis

import (
	"cmp"
	"slices"

	"ldaplens-audit/internal/models"
)

var rank = map[models.Severity]int{
	models.SeverityCritical: 0, models.SeverityHigh: 1,
	models.SeverityWarning: 2, models.SeverityInfo: 3,
}

// Apply sorts findings by severity and merges identical remediations.
func Apply(rep *models.Report) {
	Correlate(rep)
	slices.SortStableFunc(rep.Findings, func(a, b models.Finding) int {
		return cmp.Compare(rank[a.Severity], rank[b.Severity])
	})
	index := map[string]int{}
	rep.Recommendations = []models.Recommendation{}
	for _, f := range rep.Findings {
		i, ok := index[f.Remediation]
		if !ok {
			i = len(rep.Recommendations)
			index[f.Remediation] = i
			rep.Recommendations = append(rep.Recommendations, models.Recommendation{Text: f.Remediation})
		}
		rep.Recommendations[i].FindingIDs = append(rep.Recommendations[i].FindingIDs, f.ID)
	}
}
