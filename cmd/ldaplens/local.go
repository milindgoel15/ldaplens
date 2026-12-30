package main

import (
	"ldaplens-audit/internal/collectors"
	"ldaplens-audit/internal/collectors/linux"
	"ldaplens-audit/internal/collectors/windows"
	"ldaplens-audit/internal/models"
)

type localOptions struct{ deep, skipLogs, checkKey bool }

// localCollector returns the collector for this host's directory service,
// or nil when there is none to inspect.
func localCollector(s models.System, o localOptions) collectors.Collector {
	switch s.Environment {
	case models.EnvLinuxOpenLDAP:
		c := linux.New()
		c.Deep, c.SkipLogs, c.CheckKey = o.deep, o.skipLogs, o.checkKey
		return c
	case models.EnvWindowsDC:
		c := windows.New(s.SystemRoot)
		c.Deep, c.SkipLogs = o.deep, o.skipLogs
		return c
	}
	return nil
}
