// Package reporting writes reports to disk.
package reporting

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"ldaplens-audit/internal/models"
)

// DefaultDir is where reports go unless --output says otherwise.
const DefaultDir = "ldaplens-reports"

// freeName returns a timestamped path that does not replace an older report.
func freeName(dir string, rep *models.Report) (string, error) {
	stem := "report-" + rep.Metadata.Timestamp.Local().Format("20060102-150405")
	name := stem + ".json"
	for n := 2; n < 1000; n++ {
		path := filepath.Join(dir, name)
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return path, nil
		} else if err != nil {
			return "", err
		}
		name = fmt.Sprintf("%s-%d.json", stem, n)
	}
	return "", errors.New("too many reports with the same timestamp")
}

// EncodeJSON writes rep as indented JSON.
func EncodeJSON(w io.Writer, rep *models.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// WriteJSON atomically writes a timestamped report into dir and returns its path.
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
	if path, err = freeName(dir, rep); err != nil {
		return "", fmt.Errorf("name report: %w", err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return "", fmt.Errorf("save report: %w", err)
	}
	return path, nil
}
