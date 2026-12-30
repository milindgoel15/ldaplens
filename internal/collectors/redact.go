package collectors

import "regexp"

var redactions = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?i)\b(uid|cn|sAMAccountName|userPrincipalName|authzid|authcid)="?[^,"\s]+`), "$1=<redacted>"},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|credentials)\s*[:=]\s*\S+`), "$1=<redacted>"},
	{regexp.MustCompile(`[\w.+-]+@[\w-]+(\.[\w-]+)+`), "<redacted-account>"},
	{regexp.MustCompile(`\b[A-Za-z0-9-]+\\[A-Za-z0-9._$-]+\b`), "<redacted-account>"},
	{regexp.MustCompile(`S-1-5-21(-\d+)+`), "<redacted-sid>"},
}

// Redact masks account names and secrets in log text. It is best effort.
func Redact(s string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.with)
	}
	return s
}
