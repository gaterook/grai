package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/gaterook/grai/internal/teams"
	"github.com/gaterook/grai/ui"
)

// Keep group management on the same authenticated local page as other settings.
func (s *Server) registerSharing(mux *http.ServeMux) {
	mux.HandleFunc("GET /sharing", func(w http.ResponseWriter, r *http.Request) {
		if s.authenticatePage(w, r) {
			s.renderScreen(w, ScreenSharing, ui.LoopbackPage{})
		}
	})
	mux.HandleFunc("GET /api/sharing/status", s.apiGuard(func(w http.ResponseWriter, r *http.Request) {
		status, err := s.engine.SharingStatus(r.Context())
		if err != nil {
			if s.engine.SharingActive() {
				writeJSONError(w, http.StatusServiceUnavailable, teams.ErrNetwork.Error())
				return
			}
			sharingError(w, err, "Could not load sharing settings. Refresh to try again.")
			return
		}
		if status.Email == "" {
			writeJSON(w, http.StatusOK, struct{}{})
			return
		}
		status.Server = ""
		writeJSON(w, http.StatusOK, status)
	}))
	mux.HandleFunc("GET /api/sharing/endpoints", s.apiGuard(func(w http.ResponseWriter, r *http.Request) {
		items, err := s.engine.SharingEndpoints(r.Context())
		if err != nil {
			sharingError(w, err, "Could not load your connections.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	}))
	mux.HandleFunc("GET /api/sharing/received-tools", s.apiGuard(func(w http.ResponseWriter, r *http.Request) {
		items, err := s.engine.SharedTools(r.Context())
		if err != nil {
			sharingError(w, err, "Could not load the tools shared with you.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	}))
	mux.HandleFunc("POST /api/sharing/code", s.apiGuard(sharingMutation(
		"Could not send a sign-in code. Check your email address and try again in a minute.",
		func(ctx context.Context, in struct {
			Email string `json:"email"`
		}) error {
			return s.engine.SharingCode(ctx, teams.SignIn{Email: in.Email})
		})))
	mux.HandleFunc("POST /api/sharing/login", s.apiGuard(sharingMutation(
		"Could not sign in. Check your email address and code or request a new code.", s.engine.SharingLogin)))
	mux.HandleFunc("POST /api/sharing/logout", s.apiGuard(sharingMutation(
		"Could not sign out. Check your connection and try again.",
		func(ctx context.Context, _ struct{}) error { return s.engine.SharingLogout(ctx) })))
	mux.HandleFunc("POST /api/sharing/forget", s.apiGuard(sharingMutation(
		"Could not remove your local sharing keys.",
		func(ctx context.Context, _ struct{}) error { return s.engine.SharingForget(ctx) })))
	mux.HandleFunc("POST /api/sharing/action", s.apiGuard(sharingMutation(
		"Could not apply this change. Refresh and check your role, recipients, and tool permissions.",
		func(ctx context.Context, in sharingAction) error {
			for _, tool := range in.Tools {
				in.Action.Tools = append(in.Action.Tools, teams.Tool{Connection: tool.Connection, Tool: tool.Tool, Ceiling: tool.Ceiling})
			}
			return s.engine.SharingAction(ctx, in.Action)
		})))
	mux.HandleFunc("POST /api/sharing/received-tools", s.apiGuard(sharingMutation(
		"Could not update this tool. Refresh and check your access.",
		func(ctx context.Context, in struct {
			Endpoint   string `json:"endpoint"`
			Connection string `json:"connection"`
			Tool       string `json:"tool"`
			Mode       string `json:"mode"`
		}) error {
			return s.engine.SetSharedMode(ctx, in.Endpoint, in.Connection, in.Tool, in.Mode)
		})))
}

// Accept tool references and requested permissions only. The engine resolves
// the current local definitions, schemas and constraints for those references.
type sharingAction struct {
	teams.Action
	Tools []struct {
		Connection string `json:"connection"`
		Tool       string `json:"tool"`
		Ceiling    string `json:"ceiling"`
	} `json:"tools"`
}

func sharingMutation[T any](failure string, apply func(context.Context, T) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in *T
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBodyBytes))
		dec.DisallowUnknownFields()
		if r.URL.RawQuery != "" || dec.Decode(&in) != nil || in == nil || dec.Decode(new(any)) != io.EOF {
			writeJSONError(w, http.StatusBadRequest, "Invalid sharing request.")
			return
		}
		if err := apply(r.Context(), *in); err != nil {
			sharingError(w, err, failure)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// A remote error or decoder error could contain credentials or arbitrary
// server-supplied text. Return only fixed messages to the browser.
func sharingError(w http.ResponseWriter, err error, fallback string) {
	if errors.Is(err, teams.ErrInvitationMail) {
		writeJSONError(w, http.StatusServiceUnavailable, teams.ErrInvitationMail.Error())
		return
	}
	if errors.Is(err, teams.ErrInvitationLimited) {
		writeJSONError(w, http.StatusTooManyRequests, teams.ErrInvitationLimited.Error())
		return
	}
	if errors.Is(err, teams.ErrNetwork) {
		writeJSONError(w, http.StatusServiceUnavailable, teams.ErrNetwork.Error())
		return
	}
	for _, known := range []error{teams.ErrSession, teams.ErrUnavailable} {
		if errors.Is(err, known) {
			writeJSONError(w, http.StatusBadRequest, known.Error())
			return
		}
	}
	writeJSONError(w, http.StatusBadRequest, fallback)
}
