package serve

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckProviderRefusesAnUnknownName(t *testing.T) {
	s := newProviderEditServer(t)
	s.AllowProviderEdit()
	srv := httptest.NewServer(operatorHandler(s))
	defer srv.Close()

	resp := postProvider(t, srv.URL, "/providers/check", `{"name":"nobody"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("checking an unknown provider = %d, want 404", resp.StatusCode)
	}
}

// relayWithOnlyV1Models answers a model list under /v1 and nothing at the bare
// host, the shape of a relay whose chat lives under /v1 as well.
func relayWithOnlyV1Models(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"model-x"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}
