package theme

import (
	"os"
	"path/filepath"
	"testing"

	"reasonix/internal/ext/pluginpkg"
)

func installThemePlugin(t *testing.T, home string, enabled bool) string {
	t.Helper()
	root := filepath.Join(home, "plugins", "neon")
	writePack(t, filepath.Join(root, "themes"), "night", minimal)
	if err := os.WriteFile(filepath.Join(root, "themes", "night", "background.png"), []byte("png"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := `{"apiVersion":"reasonix.io/plugin/v2","name":"neon","version":"1.0.0","contributes":{"themes":["themes/*/theme.json"]}}`
	if err := os.WriteFile(filepath.Join(root, pluginpkg.NativeManifest), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := pluginpkg.Upsert(home, pluginpkg.InstalledPlugin{Name: "neon", Root: "plugins/neon", Version: "1.0.0", ManifestKind: "reasonix", Enabled: enabled}); err != nil {
		t.Fatal(err)
	}
	return root
}
