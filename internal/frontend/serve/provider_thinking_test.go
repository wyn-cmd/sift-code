package serve

import (
	"encoding/json"
	"net/http"
	"testing"
)

// thinkingOf reads the switch's two fields off the list the panel renders from.
func thinkingOf(t *testing.T, base, name string) (canSet, sends bool) {
	t.Helper()
	resp, err := http.Get(base + "/providers")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []struct {
		Name           string `json:"name"`
		CanSetThinking bool   `json:"canSetThinking"`
		SendsThinking  bool   `json:"sendsThinking"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	for _, p := range out {
		if p.Name == name {
			return p.CanSetThinking, p.SendsThinking
		}
	}
	t.Fatalf("provider %q missing from the list", name)
	return false, false
}
