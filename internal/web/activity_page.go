package web

import (
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/store"
)

// The original no-query view includes chain verification. Range requests
// can page through history without verifying the full database each time.
func (s *Server) apiActivityPage(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	page, ok := activityRange(q)
	if err != nil || !ok {
		writeJSONError(w, http.StatusBadRequest, "Invalid activity range or cursor.")
		return
	}
	rep, err := s.engine.BrowserActivity(r.Context(), page, len(q) == 0)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "GRAI could not read the audit log.")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func activityRange(q url.Values) (store.ActivityRange, bool) {
	page := store.ActivityRange{To: math.MaxInt64, Limit: 100}
	for key, values := range q {
		if len(values) != 1 {
			return page, false
		}
		var err error
		switch key {
		case "from":
			page.From, err = strconv.ParseInt(values[0], 10, 64)
		case "to":
			page.To, err = strconv.ParseInt(values[0], 10, 64)
		case "limit":
			page.Limit, err = strconv.Atoi(values[0])
		case "cursor":
			parts := strings.SplitN(values[0], ":", 3)
			if len(parts) != 3 || parts[1] != "tool_call" && parts[1] != "setup_change" {
				return page, false
			}
			page.LastKind = parts[1]
			page.LastTime, err = strconv.ParseInt(parts[0], 10, 64)
			if err == nil {
				page.LastID, err = strconv.ParseInt(parts[2], 10, 64)
			}
		default:
			return page, false
		}
		if err != nil {
			return page, false
		}
	}
	if page.LastKind != "" && (page.LastTime < page.From || page.LastTime >= page.To || page.LastID <= 0) {
		return page, false
	}
	return page, page.From >= 0 && page.To > page.From && page.Limit > 0 && page.Limit <= 1000
}
