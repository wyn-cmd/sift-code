package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestMachineSettingsFileBackupRequiresLocalOwner(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	h := NewHub(HubOptions{})
	defer h.Shutdown()
	request := func(path string) {
		t.Helper()
		w := httptest.NewRecorder()
		operatorHandler(h).ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		var refusal struct{ Code string }
		if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &refusal) != nil || refusal.Code != "settings.local_runtime_required" {
			t.Fatalf("%s = %d %s", path, w.Code, w.Body.String())
		}
	}
	request("/host/settings/backups/file")
	hubRuntime(t, h, testenv.TempDir(t))
	request("/host/settings/runtime/missing/backups/file")
}
