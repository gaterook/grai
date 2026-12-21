package web

import "net/http"

func (s *Server) apiInsights(w http.ResponseWriter, r *http.Request) {
	days, err := s.engine.Store().DailyInsights(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "GRAI could not summarize the audit log.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": days})
}
