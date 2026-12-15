package theme

import (
	"os"
	"path/filepath"
	"testing"
)

func writePack(t *testing.T, root, id, body string) {
	t.Helper()
	dir := filepath.Join(root, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestName), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const minimal = `{"schemaVersion":1,"id":"x","name":"Dusk","author":"me",
 "tokens":{"light":{"bg":"#FFFFFF","fg":"#111111"},"dark":{"bg":"#000000","fg":"#EEEEEE"}}}`
