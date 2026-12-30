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

// EncodeJSON writes rep as indented JSON.
func EncodeJSON(w io.Writer, rep *models.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// freeStem returns a timestamped path without extension that replaces nothing.
func freeStem(dir string, rep *models.Report) (string, error) {
	base := "report-" + rep.Metadata.Timestamp.Local().Format("20060102-150405")
	name := base
	for n := 2; n < 1000; n++ {
		stem := filepath.Join(dir, name)
		used := false
		for _, ext := range []string{".json", ".html"} {
			if _, err := os.Lstat(stem + ext); err == nil {
				used = true
			} else if !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
		}
		if !used {
			return stem, nil
		}
		name = fmt.Sprintf("%s-%d", base, n)
	}
	return "", errors.New("too many reports with the same timestamp")
}

// Write saves the report in each format ("json" or "html") under one name.
// Files are owner-only on Unix. On Windows they inherit the directory ACL.
func Write(dir string, rep *models.Report, formats ...string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}
	stem, err := freeStem(dir, rep)
	if err != nil {
		return nil, fmt.Errorf("name report: %w", err)
	}
	var paths []string
	for _, format := range formats {
		encode := EncodeJSON
		switch format {
		case "json":
		case "html":
			encode = EncodeHTML
		default:
			return paths, fmt.Errorf("unknown format %q", format)
		}
		path := stem + "." + format
		if err := writeFile(path, rep, encode); err != nil {
			return paths, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}

// writeFile writes atomically through a new temporary file.
func writeFile(path string, rep *models.Report, encode func(io.Writer, *models.Report) error) (err error) {
	// CreateTemp uses mode 0600 and never follows an existing file.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".report-*.tmp")
	if err != nil {
		return fmt.Errorf("create report: %w", err)
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err = encode(tmp, rep); err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("close report: %w", err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("save report: %w", err)
	}
	return nil
}
