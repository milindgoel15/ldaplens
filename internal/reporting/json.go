// Package reporting writes reports to disk.
package reporting

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"ldaplens-audit/internal/models"
)

// JSONFileName is the name of the JSON report.
const JSONFileName = "report.json"

// EncodeJSON writes rep as indented JSON.
func EncodeJSON(w io.Writer, rep *models.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// WriteJSON atomically writes report.json into dir and returns its path.
// The file is owner-only on Unix. On Windows it inherits the directory ACL.
func WriteJSON(dir string, rep *models.Report) (path string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create output directory: %w", err)
	}
	// CreateTemp uses mode 0600 and never follows an existing file.
	tmp, err := os.CreateTemp(dir, ".report-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create report: %w", err)
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err = EncodeJSON(tmp, rep); err != nil {
		return "", fmt.Errorf("encode report: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return "", fmt.Errorf("close report: %w", err)
	}
	path = filepath.Join(dir, JSONFileName)
	if err = os.Rename(tmp.Name(), path); err != nil {
		return "", fmt.Errorf("save report: %w", err)
	}
	return path, nil
}
