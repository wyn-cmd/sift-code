package serve

import (
	"net/http"

	"reasonix/internal/session/control"
)

// stats answers the active session's host-local timing breakdown. It is
// observational only and never enters the model's prompt or context.
func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.ctl().(interface{ TimingStats() control.TimingStats }); ok {
		writeJSON(w, v.TimingStats())
		return
	}
	writeJSON(w, control.TimingStats{})
}
