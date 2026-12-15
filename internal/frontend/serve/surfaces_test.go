package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"reasonix/internal/base/testenv"
)

func surfaceServer(t *testing.T) string {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	srv := httptest.NewServer(operatorHandler(New(&pluginCtl{root: testenv.TempDir(t)}, NewBroadcaster())))
	t.Cleanup(srv.Close)
	return srv.URL
}

func readSlots(t *testing.T, base string) map[string]string {
	t.Helper()
	resp, err := http.Get(base + "/surfaces")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Slots map[string]string `json:"slots"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return body.Slots
}
