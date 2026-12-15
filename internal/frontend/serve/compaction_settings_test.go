package serve

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func conflictCodeOf(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
	var got struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	return got.Code
}

func TestRebuildFailedKeepsGenuineFailuresDistinct(t *testing.T) {
	rec := httptest.NewRecorder()
	rebuildFailed(rec, errors.New("boom"))
	if got := conflictCodeOf(t, rec.Result()); got != "runtime.rebuild_failed" {
		t.Fatalf("code = %q, want runtime.rebuild_failed", got)
	}
}
