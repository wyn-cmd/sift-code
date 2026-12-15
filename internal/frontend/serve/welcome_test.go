package serve

import (
	"encoding/json"
	"net/http"
	"testing"
)

func welcomeSeen(t *testing.T, base string) bool {
	t.Helper()
	resp, err := http.Get(base + "/welcome")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /welcome = %d", resp.StatusCode)
	}
	var out struct {
		Seen bool `json:"seen"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Seen
}
