package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gaterook/grai/internal/audit"
	"github.com/gaterook/grai/internal/clients"
)

// apiConnectClient is the signed-in person's setup action. No client grant is
// created or restored here. A grant still requires an actual MCP handshake.
func (s *Server) apiConnectClient(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	if err := decodeJSONBody(r, &body); err != nil || len(body) != 1 || body["target"] == "" {
		writeJSONError(w, http.StatusBadRequest, "Choose one AI app to set up.")
		return
	}
	if !s.clientSetup.TryLock() {
		writeJSONError(w, http.StatusConflict, "Another AI app setup is in progress. Try again when it finishes.")
		return
	}
	defer s.clientSetup.Unlock()
	target := body["target"]
	res, err := clients.ConnectFromConsole(r.Context(), s.engine.HomeDir(), target)
	// Never return a client config preview, program output or raw setup error.
	if err != nil {
		switch {
		case errors.Is(err, clients.ErrUnknownTarget):
			writeJSONError(w, http.StatusBadRequest, "Choose a supported AI app.")
		case errors.Is(err, clients.ErrUnmarkedEntry):
			writeJSONError(w, http.StatusConflict, "This app already has a custom GRAI entry. Review it in the app’s configuration. GRAI left it unchanged.")
		case errors.Is(err, clients.ErrNoStableCLI):
			writeJSONError(w, http.StatusConflict, "GRAI could not locate a standalone CLI. Install GRAI and run grai ui from your terminal.")
		default:
			writeJSONError(w, http.StatusInternalServerError, "Could not finish setup. Check the app’s configuration and file permissions.")
		}
		return
	}
	state, message := clientSetupMessage(res)
	// The file or plugin may have been written even if the browser closed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	err = s.engine.Store().AppendSetupChange(ctx, &audit.SetupChangeRow{
		What: "client-setup", Subject: target, ChangeTo: state, ByActor: "loopback-user",
	})
	if err != nil {
		message += " GRAI could not confirm the audit record. Check record integrity."
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": message})
}

func clientSetupMessage(res clients.Result) (state, message string) {
	switch res.Mode {
	case "mcpb":
		return "bundle-created", "Open " + res.ArtifactPath + " in Claude Desktop and confirm installation."
	case "mcp-json":
		if res.Client == "antigravity" {
			return "configured", "GRAI is configured for Antigravity. Restart Antigravity to connect."
		}
		return "configured", "GRAI is configured for Grok Build. Reload its MCP servers to connect."
	case "toml":
		return "configured", "GRAI is configured in config.toml. Restart Codex to connect."
	default:
		name := "Codex"
		if res.Client == "claude-code" {
			name = "Claude Code"
		}
		if res.CLIExecuted {
			return "installed", name + " reported that the GRAI plugin was installed. Restart " + name + " to connect."
		}
		return "staged", "The local " + name + " plugin is ready. Installation is unconfirmed. Check the app’s CLI and local gaterook marketplace, then retry setup."
	}
}
