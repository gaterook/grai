package web

import (
	"errors"
	"net/http"

	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/store"
)

func (s *Server) apiEndpoint(w http.ResponseWriter, r *http.Request) {
	var settings ops.EndpointSettings
	var err error
	if r.Method == http.MethodPost {
		var change ops.EndpointChange
		if err := decodeJSONBody(r, &change); err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid endpoint settings.")
			return
		}
		settings, err = s.engine.ChangeEndpoint(r.Context(), change)
	} else {
		settings, err = s.engine.EndpointSettings(r.Context())
	}
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, settings)
	case errors.Is(err, store.ErrRecordNotSaved):
		writeJSON(w, http.StatusOK, struct {
			ops.EndpointSettings
			Warning string `json:"warning"`
		}{settings, err.Error()})
	case errors.Is(err, ops.ErrInvalidInput):
		writeJSONError(w, http.StatusBadRequest, "Choose one setting and include the current endpoint revision.")
	case errors.Is(err, store.ErrConflict):
		writeJSONError(w, http.StatusConflict, "Endpoint settings changed. Refresh and review them again.")
	case errors.Is(err, store.ErrRowChanged), errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusConflict, "GRAI could not verify the endpoint. Check record integrity.")
	default:
		writeJSONError(w, http.StatusInternalServerError, "GRAI could not access the endpoint settings.")
	}
}
