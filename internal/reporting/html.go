package reporting

import (
	_ "embed"
	"html/template"
	"io"
	"slices"
	"strings"

	"ldaplens-audit/internal/models"
)

//go:embed templates/report.html
var htmlSource string

var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"lower": func(v any) string {
		switch s := v.(type) {
		case models.Status:
			return strings.ToLower(string(s))
		case models.Severity:
			return strings.ToLower(string(s))
		}
		return ""
	},
	"join": func(s []string) string { return strings.Join(s, ", ") },
}).Parse(htmlSource))

type section struct {
	ID, Title, Empty string
	Checks           []models.Check
}

type htmlData struct {
	*models.Report
	Verdict    string
	Sections   []section
	Skipped    []models.Check
	Categories []string
	RootCauses []models.Finding
}

var layout = []struct {
	id, title  string
	categories []string
	prefix     string // limits or selects checks by ID prefix
}{
	{"directory", "Directory service", []string{"environment", "service", "config"}, ""},
	{"ports", "Listeners and ports", []string{"listeners"}, ""},
	{"connectivity", "DNS and TCP connectivity", []string{"dns", "tcp"}, ""},
	{"tls", "TLS protocol compatibility", []string{"tls"}, "tls.version|tls.handshake"},
	{"ciphers", "Cipher suite analysis", []string{"tls", "schannel"}, "tls.weak|tls.cipher|schannel"},
	{"chain", "Certificate validation", []string{"certificate"}, ""},
	{"firewall", "Firewall inspection", []string{"firewall"}, ""},
	{"ldap", "LDAP RootDSE and StartTLS", []string{"ldap"}, ""},
	{"events", "System event findings", []string{"logs"}, ""},
}

func buildHTML(rep *models.Report) htmlData {
	d := htmlData{Report: rep, Verdict: "No problems found in the checks that ran"}
	switch {
	case rep.Summary.Failed > 0:
		d.Verdict = "Problems need attention"
	case rep.Summary.Errors > 0:
		d.Verdict = "Some checks could not run"
	case rep.Summary.Warnings > 0 || len(rep.Findings) > 0:
		d.Verdict = "Review the warnings"
	}
	for _, l := range layout {
		s := section{ID: l.id, Title: l.title, Empty: "No results. See skipped checks."}
		for _, c := range rep.Checks {
			if !slices.Contains(l.categories, c.Category) || c.Status == models.StatusSkipped {
				continue
			}
			if l.prefix != "" && !slices.ContainsFunc(strings.Split(l.prefix, "|"), func(p string) bool {
				return strings.HasPrefix(c.ID, p)
			}) {
				continue
			}
			s.Checks = append(s.Checks, c)
		}
		d.Sections = append(d.Sections, s)
	}
	for _, c := range rep.Checks {
		if c.Status == models.StatusSkipped || c.Status == models.StatusError {
			d.Skipped = append(d.Skipped, c)
		}
	}
	for _, f := range rep.Findings {
		if !slices.Contains(d.Categories, f.Category) {
			d.Categories = append(d.Categories, f.Category)
		}
		if f.Category == "root-cause" {
			d.RootCauses = append(d.RootCauses, f)
		}
	}
	slices.Sort(d.Categories)
	return d
}

// EncodeHTML writes a self-contained report. html/template escapes all values.
func EncodeHTML(w io.Writer, rep *models.Report) error {
	return htmlTemplate.Execute(w, buildHTML(rep))
}
