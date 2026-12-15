package serve

import (
	"encoding/json"
	"net/http"
	"testing"
)

func personaRefusal(t *testing.T, resp *http.Response) (int, string) {
	t.Helper()
	defer resp.Body.Close()
	var out struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode refusal: %v", err)
	}
	return resp.StatusCode, out.Code
}
