package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/websearch"
)

func webAccessFile(t *testing.T) config.WebAccessSettings {
	t.Helper()
	return config.LoadForEdit(config.UserConfigPath()).Tools.WebAccessSettings
}

func webAccessRefusal(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var body struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return body.Code
}

func searxngAt(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func probeBody(t *testing.T, resp *http.Response) websearch.SearxngProbe {
	t.Helper()
	defer resp.Body.Close()
	var out websearch.SearxngProbe
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func saveSearxng(t *testing.T, base, addr string) {
	t.Helper()
	postProvider(t, base, "/web-access-settings", `{"searxng_url":"`+addr+`"}`).Body.Close()
}

func TestNoPairedDeviceCanTurnTheVideoAddressSwitchOn(t *testing.T) {
	s := newProviderEditServer(t)
	s.AllowProviderEdit()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		operatorHandler(s).ServeHTTP(w, r.WithContext(withDeviceReach(r.Context(), "phone", 1)))
	}))
	defer srv.Close()
	resp := postProvider(t, srv.URL, "/web-access-settings", `{"video_url_passthrough":true}`)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK || config.LoadForEdit(config.UserConfigPath()).Tools.VideoURLPassthrough {
		t.Fatalf("a paired device turned the switch on: %d", resp.StatusCode)
	}
}
