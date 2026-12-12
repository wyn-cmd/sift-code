package serve

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestMachineSettingsFollowLiveLocalRuntime(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	h := NewHub(HubOptions{})
	local := hubRuntime(t, h, testenv.TempDir(t))
	handler := operatorHandler(h)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, "http://localhost/host/settings"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(w, req)
		return w
	}
	read := func() {
		t.Helper()
		w := request(http.MethodGet, "/appearance", "")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"zoomRange"`) {
			t.Fatalf("machine appearance = %d %s", w.Code, w.Body.String())
		}
	}
	read()
	w := request(http.MethodPost, "/appearance", `{"language":"en"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("save machine appearance = %d %s", w.Code, w.Body.String())
	}
	if err := h.Close(local.ID); err != nil {
		t.Fatal(err)
	}
	w = request(http.MethodGet, "/appearance", "")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"settings.local_runtime_required"`) {
		t.Fatalf("remote-only machine settings = %d %s", w.Code, w.Body.String())
	}
	hubRuntime(t, h, testenv.TempDir(t))
	read()
	w = request(http.MethodPost, "/submit", `{"text":"must not run"}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("session action = %d", w.Code)
	}
}
