// Package platform identifies the host and its directory services.
//
// Parsing and classification are pure functions, so they test on any OS.
// Only the host_*.go files touch operating system APIs.
package platform

import (
	"os"
	"runtime"
	"strings"
	"unicode"

	"ldaplens-audit/internal/models"
)

const maxFieldLen = 256

// Result is the outcome of detection, including what could not be read.
type Result struct {
	System models.System
	Errors []models.CollectionError
}

func (r *Result) addError(msg string) {
	r.Errors = append(r.Errors, models.CollectionError{Collector: "platform", Message: Clean(msg)})
}

// Detect inspects the running host. It never fails; gaps go into Errors.
func Detect() Result {
	r := Result{System: models.System{
		OS:                runtime.GOOS,
		Architecture:      runtime.GOARCH,
		Environment:       models.EnvUnsupported,
		DirectoryService:  models.DirNone,
		DirectoryServices: []models.DirectoryService{},
	}}
	if h, err := os.Hostname(); err != nil {
		r.addError("hostname: " + err.Error())
	} else {
		r.System.Hostname = Clean(h)
	}
	detectHost(&r)
	return r
}

// Clean strips control characters and bounds the length of host-supplied text.
func Clean(s string) string {
	s = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimSpace(s)
	if runes := []rune(s); len(runes) > maxFieldLen {
		s = string(runes[:maxFieldLen])
	}
	return s
}

// primaryService summarizes the supported and unsupported services found.
func primaryService(list []models.DirectoryService) string {
	switch len(list) {
	case 0:
		return models.DirNone
	case 1:
		return list[0].Type
	}
	return models.DirMultiple
}
