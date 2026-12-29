package models

import "time"

// Certificate roles.
const (
	RoleServer       = "server"
	RoleIntermediate = "intermediate"
	RoleRoot         = "root"
	RoleOther        = "other"
)

// Certificate describes one public certificate. Private keys are never held.
type Certificate struct {
	Endpoint  string    `json:"endpoint"`
	Position  int       `json:"position"`
	Role      string    `json:"role"`
	Served    bool      `json:"served"` // false: taken from the local trust store
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Serial    string    `json:"serial"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DaysLeft  int       `json:"days_left"`
	SANs      []string  `json:"san"`
	Usages    []string  `json:"eku"`
	Key       string    `json:"key"`
	Signature string    `json:"signature_algorithm"`
	SHA256    string    `json:"sha256"`
}
