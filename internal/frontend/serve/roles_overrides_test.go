package serve

import (
	"os"
	"testing"

	"reasonix/internal/contract/config"
)

func writeSubagentOverrides(t *testing.T, models string) {
	t.Helper()
	path := config.UserConfigPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw) + "\n[agent]\nsubagent_model = \"existing/model-a\"\n\n[agent.subagent_models]\n" + models + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
