package catalog

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// modelsServer answers GET .../models the way one protocol's gateway does, and
// 401s every other auth shape — which is how the probe tells them apart.
func modelsServer(t *testing.T, wantAuth func(*http.Request) bool, ids ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/models") {
			http.NotFound(w, r)
			return
		}
		if !wantAuth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body := struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}{}
		for _, id := range ids {
			body.Data = append(body.Data, struct {
				ID string `json:"id"`
			}{ID: id})
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func bearer(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer k" }
func xAPIKey(r *http.Request) bool {
	return r.Header.Get("x-api-key") == "k" && r.Header.Get("Authorization") == ""
}

type rtErr struct{}

func (rtErr) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("proxy: connection reset")
}
