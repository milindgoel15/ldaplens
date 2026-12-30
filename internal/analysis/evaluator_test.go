package analysis

import (
	"testing"
	"time"

	"ldaplens-audit/internal/models"
)

func TestCorrelate(t *testing.T) {
	rep := models.NewReport("t", time.Now())
	rep.Checks = []models.Check{
		{ID: "service.active@slapd", Status: models.StatusFail},
		{ID: "tcp.ports@127.0.0.1", Status: models.StatusWarning},
	}
	rep.Certificates = []models.Certificate{
		{Endpoint: "file:/c.pem", SHA256: "aaa"},
		{Endpoint: "ldaps://127.0.0.1:636", Served: true, SHA256: "bbb"},
	}
	Apply(rep)
	if len(rep.Findings) != 2 || rep.Findings[0].ID != "rootcause.service_down" || rep.Findings[1].ID != "rootcause.stale_certificate" {
		t.Fatalf("%+v", rep.Findings)
	}

	remote := models.NewReport("t", time.Now())
	remote.Checks = []models.Check{{ID: "service.active@slapd", Status: models.StatusFail},
		{ID: "tcp.connect@ldaps://other:636", Status: models.StatusFail}}
	Apply(remote)
	if len(remote.Findings) != 0 {
		t.Errorf("local state explained a remote failure: %+v", remote.Findings)
	}
}
