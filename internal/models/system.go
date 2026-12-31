// Package models defines the versioned, platform-neutral report schema.
package models

// Environment classifies the audited host.
type Environment string

const (
	EnvWindowsDC       Environment = "windows-domain-controller"
	EnvWindowsNoADDS   Environment = "windows-server-without-adds"
	EnvLinuxOpenLDAP   Environment = "linux-openldap"
	EnvLinuxNoOpenLDAP Environment = "linux-without-openldap"
	EnvUnsupported     Environment = "unsupported"
)

// Directory service identifiers.
const (
	DirActiveDirectory = "active-directory"
	DirOpenLDAP        = "openldap"
	Dir389DS           = "389-ds"
	DirNone            = "none"
	DirMultiple        = "multiple"
)

// DirectoryService describes one detected directory service.
type DirectoryService struct {
	Type      string   `json:"type"`
	Supported bool     `json:"supported"`
	Running   *bool    `json:"running,omitempty"` // nil means unknown
	Evidence  []string `json:"evidence"`
}

// System holds facts about the host. Empty strings mean "not determined".
type System struct {
	OS                 string             `json:"os"`
	OSName             string             `json:"os_name,omitempty"`
	OSVersion          string             `json:"os_version,omitempty"`
	KernelVersion      string             `json:"kernel_version,omitempty"`
	Architecture       string             `json:"architecture"` // architecture of this binary
	NativeArchitecture string             `json:"native_architecture,omitempty"`
	Hostname           string             `json:"hostname,omitempty"`
	FQDN               string             `json:"fqdn,omitempty"`
	Elevated           *bool              `json:"elevated,omitempty"` // nil means unknown
	SystemRoot         string             `json:"-"`
	Environment        Environment        `json:"environment"`
	DirectoryService   string             `json:"directory_service"`
	DirectoryServices  []DirectoryService `json:"directory_services"`
}
