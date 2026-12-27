package serve

import (
	"context"
	"net/http"

	"reasonix/internal/session/control"
)

// usageReport answers the active session's token/cost breakdown and wallet
// balance for /usage. Read-only; never enters model context.
func (s *Server) usageReport(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.ctl().(interface {
		UsageReport(context.Context) control.UsageReport
	}); ok {
		writeJSON(w, v.UsageReport(r.Context()))
		return
	}
	writeJSON(w, control.UsageReport{})
}
