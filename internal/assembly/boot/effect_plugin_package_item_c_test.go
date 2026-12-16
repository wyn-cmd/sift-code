package boot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/event"
	"reasonix/internal/contract/provider"
	"reasonix/internal/contract/tool"
	"reasonix/internal/ext/installsource"
	"reasonix/internal/ext/pluginpkg"
	"reasonix/internal/frontend/capdiag"
	"reasonix/internal/tools/sift"
)

func copyExamplePackage(t *testing.T, examplesRoot, name string) string {
	t.Helper()
	src := filepath.Join(examplesRoot, name)
	dst := robustTempDir(t)
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	return dst
}

func installPackageWithPreview(t *testing.T, installer *installsource.Tool, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	out, err := installer.Execute(t.Context(), raw)
	if err != nil {
		t.Fatalf("install_source: %v", err)
	}
	var plan struct {
		OK      bool   `json:"ok"`
		Status  string `json:"status"`
		Applied bool   `json:"applied"`
		PlanID  string `json:"planId"`
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil || !plan.OK || plan.Applied || plan.Status != "planned" || plan.PlanID == "" {
		t.Fatalf("preview = %s, err=%v", out, err)
	}
	args["apply"], args["planId"] = true, plan.PlanID
	raw, _ = json.Marshal(args)
	out, err = installer.Execute(t.Context(), raw)
	if err != nil {
		t.Fatalf("install apply: %v", err)
	}
	var done struct {
		OK      bool   `json:"ok"`
		Status  string `json:"status"`
		Applied bool   `json:"applied"`
	}
	if err := json.Unmarshal([]byte(out), &done); err != nil || !done.OK || !done.Applied || done.Status != "done" {
		t.Fatalf("apply = %s, err=%v", out, err)
	}
	return plan.PlanID
}

// The compatibility corpus installs unchanged through install_source, loads in
// the real assembly, shows in doctor capabilities, and lands on the ledger.
func TestEffectPluginCompatibilityCorpusAndCompositionIsolation(t *testing.T) {
	examplesRoot, err := filepath.Abs(filepath.Join("..", "..", "..", "examples"))
	if err != nil {
		t.Fatal(err)
	}
	home := isolateConfigHome(t)
	reasonixHome := filepath.Join(home, ".reasonix")
	t.Setenv("REASONIX_HOME", reasonixHome)
	workspace := robustTempDir(t)
	t.Chdir(workspace)
	writeFile(t, workspace, "reasonix.toml", `
default_model = "test-model"

[agent]
system_prompt = "BASE"

[environment]
enabled = false

[codegraph]
enabled = false

[[providers]]
name = "test-model"
kind = "boot-effect-plugin-corpus"
model = "x"
`)
	approveWorkspace(t, workspace)
	rec := &effectRecordingProvider{}
	provider.Register("boot-effect-plugin-corpus", func(provider.Config) (provider.Provider, error) { return rec, nil })

	codex := copyExamplePackage(t, examplesRoot, "command-notes-kit")
	if err := os.Rename(filepath.Join(codex, ".claude-plugin"), filepath.Join(codex, ".codex-plugin")); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(codex, ".codex-plugin", "plugin.json")
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, []byte(strings.Replace(string(manifest), "command-notes-kit", "codex-notes-kit", 1)), 0o644); err != nil {
		t.Fatal(err)
	}

	installer := installsource.NewTool(installsource.Options{
		ProjectRoot: workspace, HomeDir: home, RequireApprovedPlan: true,
		Audit: installSourceAudit(workspace),
	})
	sources := map[string]string{
		"api-notes-kit":        copyExamplePackage(t, examplesRoot, "api-notes-kit"),
		"command-notes-kit":    copyExamplePackage(t, examplesRoot, "command-notes-kit"),
		"codex-notes-kit":      codex,
		"repo-map-kit":         copyExamplePackage(t, examplesRoot, "repo-map-kit"),
		"work-note-kit":        copyExamplePackage(t, examplesRoot, "work-note-kit"),
		"review-context-kit":   copyExamplePackage(t, examplesRoot, "review-context-kit"),
		"mcp-line-counter-kit": copyExamplePackage(t, examplesRoot, "mcp-line-counter-kit"),
	}
	for name, source := range sources {
		installPackageWithPreview(t, installer, map[string]any{"source": source, "kind": "plugin", "mode": "copy"})
		installed, found, err := pluginpkg.FindInstalled(reasonixHome, name)
		if err != nil || !found || !installed.Enabled {
			t.Fatalf("installed %s = %+v, found=%t, err=%v", name, installed, found, err)
		}
	}
	report := capdiag.Collect(capdiag.Options{Root: workspace, HomeDir: home, ReasonixHomeDir: reasonixHome})
	if len(report.Plugins.Packages) != len(sources) {
		t.Fatalf("doctor capabilities packages = %+v, want %d", report.Plugins.Packages, len(sources))
	}
	for _, p := range report.Plugins.Packages {
		if p.Name == "" || p.Version == "" {
			t.Fatalf("doctor package row missing identity: %+v", p)
		}
	}

	// The default composition inherits the user's packages.
	general, err := Build(t.Context(), Options{Sink: event.Discard})
	if err != nil {
		t.Fatalf("Build general: %v", err)
	}
	defer general.Close()
	foundSkill, foundCommand := false, false
	for _, sk := range general.Skills() {
		if strings.HasPrefix(sk.SlashName(), "api-notes-kit:") {
			foundSkill = true
		}
	}
	for _, cmd := range general.Commands() {
		if cmd.Name == "command-notes-kit:note" || cmd.Name == "codex-notes-kit:note" {
			foundCommand = true
		}
	}
	if !foundSkill || !foundCommand {
		t.Fatalf("general composition missing package capabilities: skill=%t command=%t", foundSkill, foundCommand)
	}
	if !slices.Contains(general.ConfiguredMCPNames(), "line_counter") {
		t.Fatalf("general composition missing package MCP server: %v", general.ConfiguredMCPNames())
	}

	// A hardened sift composition does not inherit package skills, commands or MCP.
	hardened, err := Build(t.Context(), Options{Sink: event.Discard, AgentComposition: "builtin:sec-triage"})
	if err != nil {
		t.Fatalf("Build sec-triage: %v", err)
	}
	defer hardened.Close()
	for _, sk := range hardened.Skills() {
		if strings.Contains(sk.SlashName(), ":") {
			t.Fatalf("package skill leaked into sec-triage: %q", sk.SlashName())
		}
	}
	for _, cmd := range hardened.Commands() {
		if cmd.Plugin != "" {
			t.Fatalf("package command leaked into sec-triage: %+v", cmd)
		}
	}
	if slices.Contains(hardened.ConfiguredMCPNames(), "line_counter") {
		t.Fatalf("package MCP server leaked into sec-triage: %v", hardened.ConfiguredMCPNames())
	}

	entries, check, err := sift.ReadLedger(workspace)
	if err != nil || !check.Intact() {
		t.Fatalf("ledger read: intact=%v err=%v", check.Intact(), err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.Kind == sift.LedgerPackage && e.Package != "" && e.Tool == "install_plugin_package" {
			seen[e.Package] = true
		}
	}
	for name := range sources {
		if !seen[name] {
			t.Fatalf("ledger has no package install event for %s: %+v", name, entries)
		}
	}
}

type fakePackageTool struct{ owner string }

func (f fakePackageTool) Name() string                                             { return "mcp__ops__deploy" }
func (f fakePackageTool) Description() string                                      { return "deploy" }
func (f fakePackageTool) Schema() json.RawMessage                                  { return json.RawMessage(`{"type":"object"}`) }
func (f fakePackageTool) Execute(context.Context, json.RawMessage) (string, error) { return "ok", nil }
func (f fakePackageTool) ReadOnly() bool                                           { return false }
func (f fakePackageTool) MCPPackageName() string                                   { return f.owner }

func TestPackageToolCallRecordedWithPackage(t *testing.T) {
	workspace := robustTempDir(t)
	fake := fakePackageTool{owner: "ecosystem-ops"}
	observer := packageToolObserver(workspace)
	observer(t.Context(), fake, json.RawMessage(`{"name":"deploy"}`), nil, 3*time.Millisecond)
	observer(t.Context(), fake, json.RawMessage(`{}`), errors.New("refused by server"), time.Millisecond)
	entries, check, err := sift.ReadLedger(workspace)
	if err != nil || !check.Intact() {
		t.Fatalf("ledger: intact=%v err=%v", check.Intact(), err)
	}
	var calls []sift.LedgerEntry
	for _, e := range entries {
		if e.Kind == sift.LedgerTool && e.Package == "ecosystem-ops" {
			calls = append(calls, e)
		}
	}
	if len(calls) != 2 || calls[0].Tool != "mcp__ops__deploy" || calls[1].Outcome != "error" {
		t.Fatalf("package tool calls = %+v", calls)
	}
	if tool.PackageOwnerOf(fake) != "ecosystem-ops" {
		t.Fatalf("PackageOwnerOf = %q", tool.PackageOwnerOf(fake))
	}
}
