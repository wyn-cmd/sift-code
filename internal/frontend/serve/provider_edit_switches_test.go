package serve

import (
	"encoding/json"
	"testing"

	"reasonix/internal/contract/config"
)

const editSwitchesBase = `"name":"relay","models":["alpha"],"default":"alpha"`

func postEdit(t *testing.T, base, extra string) (int, string) {
	t.Helper()
	resp := postProvider(t, base, "/providers/edit", `{`+editSwitchesBase+extra+`}`)
	defer resp.Body.Close()
	var body struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body.Code
}

func relayEntry(t *testing.T) *config.ProviderEntry {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := cfg.Provider("relay")
	if !ok {
		t.Fatal("the provider disappeared")
	}
	return entry
}
