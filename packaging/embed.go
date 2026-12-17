// Package packaging embeds GRAI's client marketplace, plugin, skill, and .mcpb manifest assets.
package packaging

import "embed"

//go:embed all:codex all:claude-code all:claude-desktop
var FS embed.FS
