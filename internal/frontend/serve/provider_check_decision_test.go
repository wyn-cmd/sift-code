package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"reasonix/internal/contract/config"
)

type decisionService struct {
	mu    sync.Mutex
	paths []string
}

func (d *decisionService) record(r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.paths = append(d.paths, r.Method+" "+r.URL.Path)
}

func (d *decisionService) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.paths...)
}

func decisionServer(t *testing.T, systemOne http.HandlerFunc) (*httptest.Server, *decisionService) {
	t.Helper()
	svc := &decisionService{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { svc.record(r); w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("POST /v1/systemone", func(w http.ResponseWriter, r *http.Request) { svc.record(r); systemOne(w, r) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		svc.record(r)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"Not Found"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, svc
}

func checkSavedDecisionProvider(t *testing.T, baseURL string) map[string]any {
	t.Helper()
	t.Setenv("DECISION_API_KEY", "decision-key-0123456789")
	s := newProviderEditServer(t)
	edit := config.LoadForEdit(config.UserConfigPath())
	entry, ok := edit.Provider("existing")
	if !ok {
		t.Fatal("fixture provider is missing")
	}
	entry.Kind = "typesafe"
	entry.BaseURL = baseURL
	entry.Models = []string{"jev-latest"}
	entry.Default = "jev-latest"
	entry.APIKeyEnv = "DECISION_API_KEY"
	if err := edit.SaveTo(config.UserConfigPath()); err != nil {
		t.Fatal(err)
	}
	s.AllowProviderEdit()
	srv := httptest.NewServer(operatorHandler(s))
	defer srv.Close()
	return decodeCheck(t, postProvider(t, srv.URL, "/providers/check", `{"name":"existing"}`))
}

func decodeCheck(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()
	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	return got
}
