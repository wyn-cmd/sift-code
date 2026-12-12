package cli

import (
	"os"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/ext/plugin"
)

func TestMCPAddPresetPersistsPinnedReadOnlyEntryWithEnvReferences(t *testing.T) {
	home := testenv.TempDir(t)
	t.Setenv("REASONIX_HOME", home)
	t.Setenv("REASONIX_STATE_HOME", home)
	workspace := testenv.TempDir(t)
	t.Chdir(workspace)
	var probed []config.PluginEntry
	previous := mcpProbeForInstall
	mcpProbeForInstall = func(entry config.PluginEntry) (plugin.MCPInstallResult, error) {
		probed = append(probed, entry)
		return plugin.ReadyInstallResult(entry.Name, 5), nil
	}
	t.Cleanup(func() { mcpProbeForInstall = previous })

	t.Setenv("NETBOX_URL", "")
	t.Setenv("NETBOX_TOKEN", "")
	if code := mcpAddCLI([]string{"--preset", "netbox"}); code != 1 || len(probed) != 0 {
		t.Fatalf("missing env: exit=%d probes=%d; want refusal before probing", code, len(probed))
	}
	t.Setenv("NETBOX_URL", "https://netbox.example")
	t.Setenv("NETBOX_TOKEN", "nbt_literal_secret")
	if code := mcpAddCLI([]string{"--preset=netbox", "--as", "ipam"}); code != 0 {
		t.Fatalf("preset install exited %d", code)
	}
	cfg, err := config.LoadForRoot(workspace)
	if err != nil || len(cfg.Plugins) != 1 {
		t.Fatalf("config = %+v, %v", cfg, err)
	}
	e := cfg.Plugins[0]
	if e.Name != "ipam" || !e.ReadOnly || e.Command != "uvx" || len(e.Args) != 1 || e.Args[0] != "netbox-mcp-server@1.5.1" {
		t.Fatalf("persisted entry = %+v", e)
	}
	raw, err := os.ReadFile(config.UserConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if text := string(raw); strings.Contains(text, "nbt_literal_secret") || !strings.Contains(text, "read_only = true") {
		t.Errorf("user config:\n%s", text)
	}
	if code := mcpAddCLI([]string{"--preset", "nope"}); code != 2 {
		t.Errorf("unknown preset exit = %d", code)
	}
	if code := mcpAddCLI([]string{"--preset", "netbox", "--env", "X=1"}); code != 2 {
		t.Errorf("stray flag exit = %d", code)
	}
}
