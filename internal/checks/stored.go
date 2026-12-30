package checks

import (
	"crypto/x509"
	"fmt"
	"time"

	"ldaplens-audit/internal/models"
)

// AnalyzeStored checks a certificate found in a file or store. chain[0] is the
// server certificate. name, if set, must be covered by its SAN.
func AnalyzeStored(r *Recorder, source, name string, chain []*x509.Certificate, now time.Time) {
	if len(chain) == 0 {
		return
	}
	for i, c := range chain {
		r.Result.Certificates = append(r.Result.Certificates,
			certificateInfo(source, i, roleOf(i, c), false, c, now))
	}
	r.Add("cert.stored", "certificate", "Configured certificate", models.StatusInfo,
		fmt.Sprintf("%d certificate(s) read", len(chain)), nil)
	checkValidity(r, chain[0], now)
	checkIssuerValidity(r, chain[1:], now)
	checkUsage(r, chain[0])
	checkStrength(r, chain)
	if name != "" {
		checkName(r, Endpoint{ServerName: name, Local: true}, chain[0])
	}
}
