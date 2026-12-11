package agentcomposition

import (
	"encoding/json"
	"os"
	"testing"
)

func TestStudioMockBuiltinRevisionsMatchKernel(t *testing.T) {
	data, err := os.ReadFile("builtin-revisions.json")
	if err != nil {
		t.Fatal(err)
	}
	var revisions map[string]string
	if err := json.Unmarshal(data, &revisions); err != nil {
		t.Fatal(err)
	}
	for _, d := range Builtins() {
		if want := Revision(d); revisions[d.ID] != want {
			t.Errorf("refresh builtin revision for %s: got %q, want %q", d.ID, revisions[d.ID], want)
		}
	}
}
