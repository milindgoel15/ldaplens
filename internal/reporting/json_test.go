package reporting

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ldaplens-audit/internal/models"
)

func TestWriteJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	rep := models.NewReport("1.2.3", time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC))
	var path string
	var err error
	for range 2 { // the second write must not replace the first
		if path, err = one(dir, rep); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("report contains null:\n%s", b)
	}
	var back models.Report
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Metadata.SchemaVersion != models.SchemaVersion || back.Metadata.Version != "1.2.3" {
		t.Errorf("metadata %+v", back.Metadata)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("want two reports and no temporary files: %v", entries)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", info.Mode())
		}
	}
}

func TestWriteJSONUnwritable(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := one(blocker, models.NewReport("t", time.Now())); err == nil {
		t.Fatal("expected error")
	}
}

func one(dir string, rep *models.Report) (string, error) {
	paths, err := Write(dir, rep, "json")
	if err != nil {
		return "", err
	}
	return paths[0], nil
}

func TestHTMLIsOfflineAndEscaped(t *testing.T) {
	rep := models.NewReport("t", time.Now())
	evil := `<script>alert(1)</script><img src=http://evil.test/x>`
	rep.System.Hostname = evil
	rep.Checks = []models.Check{{ID: "tcp.connect@x", Title: evil, Category: "tcp", Status: models.StatusFail,
		Message: evil, Evidence: []models.Evidence{{Source: evil, Detail: evil}}}}
	rep.Findings = []models.Finding{{ID: "x", Title: evil, Category: "tcp", Severity: models.SeverityHigh,
		Explanation: evil, Evidence: rep.Checks[0].Evidence}}
	rep.Certificates = []models.Certificate{{Subject: evil, SANs: []string{evil}, Endpoint: evil}}
	var b strings.Builder
	if err := EncodeHTML(&b, rep); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"<script>alert", "<img", `src="http`, `href="http`, "@import", "url(http"} {
		if strings.Contains(out, bad) {
			t.Errorf("report contains %q", bad)
		}
	}
	for _, want := range []string{"Executive summary", "Listeners and ports", "Certificate inventory",
		"Skipped checks and limitations", "Content-Security-Policy"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}
