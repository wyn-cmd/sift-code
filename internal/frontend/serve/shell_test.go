package serve

import (
	"encoding/json"
	"net/http"
	"testing"

	"reasonix/internal/session/control"
)

func readShell(t *testing.T, base string) control.ShellSettings {
	t.Helper()
	resp, err := http.Get(base + "/shell")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /shell = %d", resp.StatusCode)
	}
	var out control.ShellSettings
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}
