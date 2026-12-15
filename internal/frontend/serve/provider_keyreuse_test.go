package serve

import (
	"encoding/json"
	"net/http"
	"testing"

	"reasonix/internal/contract/config"
)

func savedProvider(t *testing.T, name string) *config.ProviderEntry {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := cfg.Provider(name)
	if !ok {
		t.Fatalf("provider %q was not saved", name)
	}
	return entry
}

func reasonCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	var got Reason
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("status %d carried no Reason: %v", resp.StatusCode, err)
	}
	return got.Code
}
