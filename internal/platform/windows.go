package platform

import (
	"strings"

	"ldaplens-audit/internal/models"
)

// windowsFacts are raw registry values. Empty means unreadable.
type windowsFacts struct {
	ProductName  string
	Build        string
	ProductType  string // WinNT, ServerNT or LanmanNT (domain controller)
	ProcessorEnv string
	DNSDomain    string
}

func classifyWindows(f windowsFacts, r *Result) {
	if d := Clean(f.DNSDomain); d != "" && r.System.Hostname != "" {
		r.System.FQDN = strings.ToLower(r.System.Hostname + "." + d)
	}
	r.System.OSName = Clean(f.ProductName)
	r.System.OSVersion = Clean(f.Build)
	r.System.NativeArchitecture = strings.ToLower(Clean(f.ProcessorEnv))

	switch strings.ToLower(f.ProductType) {
	case "lanmannt":
		r.System.Environment = models.EnvWindowsDC
		r.System.DirectoryServices = append(r.System.DirectoryServices, models.DirectoryService{
			Type:      models.DirActiveDirectory,
			Supported: true,
			Evidence:  []string{`registry ProductOptions\ProductType = LanmanNT`},
		})
	case "servernt":
		r.System.Environment = models.EnvWindowsNoADDS
	case "winnt":
		r.System.Environment = models.EnvUnsupported
	default:
		r.System.Environment = models.EnvUnsupported
		r.addError("Windows product type could not be identified")
	}
	r.System.DirectoryService = primaryService(r.System.DirectoryServices)
}
