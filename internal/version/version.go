// Package version holds build-time version and protocol metadata for GRAI.
package version

// Build metadata (overridden via -ldflags at release time).
var (
	Version         = "0.6.0"
	ProtocolVersion = 1
	Commit          = "dev"
	BuildDate       = ""
)

// Info describes the current GRAI binary version.
type Info struct {
	Version         string `json:"version"`
	ProtocolVersion int    `json:"protocolVersion"`
	Commit          string `json:"commit"`
	BuildDate       string `json:"buildDate,omitempty"`
}

// Current returns the build metadata snapshot.
func Current() Info {
	return Info{
		Version:         Version,
		ProtocolVersion: ProtocolVersion,
		Commit:          Commit,
		BuildDate:       BuildDate,
	}
}
