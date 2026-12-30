package engine

import (
	"fmt"

	"ldaplens-audit/internal/models"
)

const categoryEnv = "environment"

// EnvironmentChecks turns detected host facts into checks.
func EnvironmentChecks(s models.System) []models.Check {
	check := func(id, title string, st models.Status, msg string) models.Check {
		return models.Check{ID: id, Title: title, Category: categoryEnv, Status: st, Message: msg}
	}
	var out []models.Check

	name := s.OSName
	if name == "" {
		name = s.OS
	}
	osStatus := models.StatusPass
	if s.OS != "linux" && s.OS != "windows" {
		osStatus = models.StatusWarning
	}
	out = append(out,
		check("env.os", "Operating system", osStatus, name),
		check("env.arch", "Architecture", models.StatusInfo, s.Architecture))

	switch {
	case s.Elevated == nil:
		out = append(out, check("env.privilege", "Privileges", models.StatusWarning, "could not determine privilege level"))
	case *s.Elevated:
		out = append(out, check("env.privilege", "Privileges", models.StatusInfo, "running elevated"))
	default:
		out = append(out, check("env.privilege", "Privileges", models.StatusInfo, "not elevated; some checks may be limited"))
	}

	if len(s.DirectoryServices) == 0 {
		out = append(out, check("env.directory", "Directory service", models.StatusWarning,
			"no supported LDAP directory service found"))
	}
	for _, d := range s.DirectoryServices {
		c := check("env.directory."+d.Type, "Directory service", models.StatusPass, d.Type+" detected")
		if !d.Supported {
			c.Status = models.StatusInfo
			c.Message = d.Type + " detected; not supported by this tool"
		} else if d.Running != nil && !*d.Running {
			c.Status = models.StatusWarning
			c.Message = fmt.Sprintf("%s installed; no running process found", d.Type)
		}
		for _, e := range d.Evidence {
			c.Evidence = append(c.Evidence, models.Evidence{Source: "platform", Detail: e})
		}
		out = append(out, c)
	}
	return out
}

// NotInspected records that local inspection did not run, so a report can
// never be read as a clean bill of health.
func NotInspected(reason string) []models.Check {
	return []models.Check{{
		ID: "local.inspection", Title: "Server configuration, certificates, firewall and logs",
		Category: "config", Status: models.StatusSkipped, Message: reason,
	}}
}
