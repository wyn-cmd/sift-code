package serve

import (
	"net/http"
	"net/http/httptest"

	"reasonix/internal/runtime/delegation"
	"reasonix/internal/session/control"
)

type subagentSource struct {
	control.SessionAPI
	runs    []delegation.RunInfo
	page    delegation.RunTranscript
	err     error
	gotRef  string
	gotFrom int
	gotMax  int
}

func (c *subagentSource) SubagentRuns() ([]delegation.RunInfo, error) { return c.runs, c.err }

func (c *subagentSource) SubagentTranscript(ref string, after, limit int) (delegation.RunTranscript, error) {
	c.gotRef, c.gotFrom, c.gotMax = ref, after, limit
	return c.page, c.err
}

func get(mux *http.ServeMux, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}
