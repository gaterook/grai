// Package version holds build-time version and protocol metadata for GRAI.
package version

// Build metadata (overridden via -ldflags at release time).
var (
	Version         = "0.6.0"
	ProtocolVersion = 1
	Commit          = "dev"
	BuildDate       = ""
)

// extraUpdateKey is an RSA public key (base64 of its DER
// SubjectPublicKeyInfo) that the updater trusts besides GRAI's release
// keys. Only test builds set it:
//
//	-ldflags "-X github.com/gaterook/grai/internal/version.extraUpdateKey=<base64>"
//
// A build that has one reports "extraUpdateKeys": true, and
// scripts/package-cli refuses to package it.
var extraUpdateKey string

// ExtraUpdateKey returns the test update key set at build time, or "".
func ExtraUpdateKey() string { return extraUpdateKey }

// Info describes the current GRAI binary version.
type Info struct {
	Version         string `json:"version"`
	ProtocolVersion int    `json:"protocolVersion"`
	Commit          string `json:"commit"`
	BuildDate       string `json:"buildDate,omitempty"`
	// ExtraUpdateKeys is set when the build trusts a test update key.
	ExtraUpdateKeys bool `json:"extraUpdateKeys,omitempty"`
}

// Current returns the build metadata snapshot.
func Current() Info {
	return Info{
		Version:         Version,
		ProtocolVersion: ProtocolVersion,
		Commit:          Commit,
		BuildDate:       BuildDate,
		ExtraUpdateKeys: extraUpdateKey != "",
	}
}
