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
		if path, err = WriteJSON(dir, rep); err != nil {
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
	if _, err := WriteJSON(blocker, models.NewReport("t", time.Now())); err == nil {
		t.Fatal("expected error")
	}
}
