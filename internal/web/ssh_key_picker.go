package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const keyPickerTimeout = 2 * time.Minute

// Only the local console can ask for a dialog. It cannot choose the program,
// the starting folder, a filename, or any arguments to the system picker.
func (s *Server) apiPickSSHKey(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	if r.URL.RawQuery != "" || r.URL.ForceQuery || decodeJSONBody(r, &body) != nil || body == nil || len(body) != 0 {
		writeJSONError(w, http.StatusBadRequest, "The file picker requires an empty JSON object.")
		return
	}
	s.mu.Lock()
	if s.cancelPicker != nil {
		s.mu.Unlock()
		writeJSONError(w, http.StatusConflict, "An SSH key picker is already open. Close it before opening another.")
		return
	}
	if s.srv == nil || r.Context().Err() != nil {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), keyPickerTimeout)
	s.cancelPicker = cancel
	pick := s.pickSSHKey
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		s.cancelPicker = nil
		s.mu.Unlock()
	}()

	// A person browsing folders may take longer than the normal HTTP write
	// deadline. The command still stops if the page disconnects or GRAI stops.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(keyPickerTimeout + 5*time.Second))
	path, err := pick(ctx)
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		writeJSONError(w, http.StatusGatewayTimeout, "The SSH key picker timed out. Try again or enter the file path manually.")
	case err != nil || path != "" && (!filepath.IsAbs(path) || !utf8.ValidString(path) || strings.ContainsAny(path, "\x00\r\n")):
		// Never include native errors, command output or a partial path.
		writeJSONError(w, http.StatusServiceUnavailable, "The SSH key picker is unavailable. Enter the file path manually.")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"path": path})
	}
}
