package web

import (
	"errors"
	"net/http"

	"github.com/gaterook/grai/internal/store"
)

// Only a signed-in browser may see the settings, review token and full diagnostics.
func (s *Server) apiIntegrity(w http.ResponseWriter, r *http.Request) {
	review, err := s.engine.IntegrityReview(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "GRAI could not check the local records.")
		return
	}
	writeJSON(w, http.StatusOK, review)
}

func (s *Server) apiAcceptIntegrity(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSONBody(r, &body); err != nil || body.Token == "" {
		writeJSONError(w, http.StatusBadRequest, "Review the current records before accepting.")
		return
	}
	result, err := s.engine.AcceptIntegrity(r.Context(), body.Token, "loopback-user")
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, result)
	case errors.Is(err, store.ErrRecordNotSaved):
		writeJSON(w, http.StatusOK, struct {
			store.AcceptResult
			Warning string `json:"warning"`
		}{result, err.Error()})
	case errors.Is(err, store.ErrReviewChanged), errors.Is(err, store.ErrConflict):
		writeJSONError(w, http.StatusConflict, "Records changed. Review them again before accepting.")
	case errors.Is(err, store.ErrVaultChanged), errors.Is(err, store.ErrRecordUnreadable), errors.Is(err, store.ErrNothingToAccept):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, "Could not confirm the changes. Review the records again.")
	}
}
