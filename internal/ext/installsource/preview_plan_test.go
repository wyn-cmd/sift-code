package installsource

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
	"reasonix/internal/ext/pluginpkg"
)

func TestApprovalPreviewShowsPackageInventoryAndHighRisk(t *testing.T) {
	source := testenv.TempDir(t)
	writeHookedPlugin(t, source)
	home := testenv.TempDir(t)
	tl := NewTool(Options{ProjectRoot: testenv.TempDir(t), HomeDir: home, RequireApprovedPlan: true})

	plan := execInstall(t, tl, map[string]any{"source": source, "kind": "plugin"})
	if !plan.OK || plan.PlanID == "" || plan.ContentDigest == "" {
		t.Fatalf("plan = %+v", plan)
	}
	args, _ := json.Marshal(map[string]any{"source": source, "kind": "plugin", "apply": true, "planId": plan.PlanID})
	preview := tool.ApprovalPreviewOf(tl, args)
	if preview == nil {
		t.Fatal("install_source did not provide an approval preview")
	}
	if !strings.Contains(preview.Title, "ticketed") {
		t.Fatalf("preview title = %q, want the package name", preview.Title)
	}
	rows := map[string]string{}
	for _, row := range preview.Rows {
		rows[row.Label] = row.Value
	}
	for label, want := range map[string]string{
		"Name":           "ticketed",
		"Version":        "1.0.0",
		"Source":         source,
		"Content digest": plan.ContentDigest,
		"Hooks":          "1",
		"Skills":         "1 (greet)",
	} {
		if !strings.Contains(rows[label], want) {
			t.Fatalf("row %q = %q, want %q; rows=%v", label, rows[label], want, rows)
		}
	}
	if len(preview.HighRisk) == 0 || !strings.Contains(strings.Join(preview.HighRisk, " "), "hooks") {
		t.Fatalf("high-risk actions = %v, want the hook action in full", preview.HighRisk)
	}
}

func TestPluginUpdatePlanShowsPreviousVersionAndDigest(t *testing.T) {
	home := testenv.TempDir(t)
	reasonixHome := filepath.Join(home, ".reasonix")
	t.Setenv("REASONIX_HOME", reasonixHome)
	tl := NewTool(Options{ProjectRoot: testenv.TempDir(t), HomeDir: home, RequireApprovedPlan: true})
	writeVersion := func(version string) string {
		src := testenv.TempDir(t)
		writeFile(t, filepath.Join(src, pluginpkg.NativeManifest), `{"apiVersion":"reasonix.io/plugin/v2","name":"upgraded","version":"`+version+`","contributes":{"skills":["skills"]}}`)
		writeFile(t, filepath.Join(src, "skills", "a", "SKILL.md"), "---\nname: a\ndescription: a\n---\nA "+version)
		return src
	}
	install := func(src string, replace bool) response {
		args := map[string]any{"source": src, "kind": "plugin", "replace": replace}
		plan := execInstall(t, tl, args)
		args["apply"], args["planId"] = true, plan.PlanID
		done := execInstall(t, tl, args)
		if !done.OK || done.Status != "done" {
			t.Fatalf("apply = %+v", done)
		}
		return plan
	}
	first := install(writeVersion("1.0.0"), false)
	if first.ContentDigest == "" {
		t.Fatal("first plan has no digest")
	}
	second := install(writeVersion("2.0.0"), true)
	if len(second.Actions) != 1 {
		t.Fatalf("update actions = %+v", second.Actions)
	}
	a := second.Actions[0]
	if a.PreviousVersion != "1.0.0" || a.PreviousDigest == "" || a.PreviousDigest != first.Actions[0].PackageDigest {
		t.Fatalf("update action previous = %q / %q, want 1.0.0 / %q", a.PreviousVersion, a.PreviousDigest, first.Actions[0].PackageDigest)
	}
	if a.PackageDigest == "" || a.PackageDigest == a.PreviousDigest {
		t.Fatalf("update digest %q did not reflect the changed package (previous %q)", a.PackageDigest, a.PreviousDigest)
	}
	if a.Version != "2.0.0" || second.ContentDigest == first.ContentDigest {
		t.Fatalf("update action version/digest = %q / %q", a.Version, second.ContentDigest)
	}
}

func TestPluginRemovalRequiresAndShowsPlan(t *testing.T) {
	home := testenv.TempDir(t)
	reasonixHome := filepath.Join(home, ".reasonix")
	t.Setenv("REASONIX_HOME", reasonixHome)
	source := testenv.TempDir(t)
	writeFile(t, filepath.Join(source, pluginpkg.NativeManifest), `{"apiVersion":"reasonix.io/plugin/v2","name":"removable","version":"1.2.3","contributes":{"skills":["skills"]}}`)
	writeFile(t, filepath.Join(source, "skills", "x", "SKILL.md"), "---\nname: x\ndescription: x\n---\nX")
	var audited []AuditEvent
	tl := NewTool(Options{ProjectRoot: testenv.TempDir(t), HomeDir: home, RequireApprovedPlan: true, RequireRemovalPlan: true,
		Audit: func(_ context.Context, ev AuditEvent) { audited = append(audited, ev) }})
	args := map[string]any{"source": source, "kind": "plugin"}
	plan := execInstall(t, tl, args)
	args["apply"], args["planId"] = true, plan.PlanID
	if done := execInstall(t, tl, args); !done.OK || done.Status != "done" {
		t.Fatalf("install = %+v", done)
	}

	remove := execInstall(t, tl, map[string]any{"op": "uninstall", "kind": "plugin", "name": "removable", "scope": "global"})
	if remove.Status != "planned" || remove.Applied || remove.PlanID == "" {
		t.Fatalf("removal without planId = %+v, want a plan", remove)
	}
	if _, found, _ := pluginpkg.FindInstalled(reasonixHome, "removable"); !found {
		t.Fatal("removal plan removed the package")
	}
	raw, _ := json.Marshal(map[string]any{"op": "uninstall", "kind": "plugin", "name": "removable", "planId": remove.PlanID})
	preview := tool.ApprovalPreviewOf(tl, raw)
	if preview == nil || !strings.Contains(preview.Title, "removable") {
		t.Fatalf("removal preview = %+v", preview)
	}
	done := execInstall(t, tl, map[string]any{"op": "uninstall", "kind": "plugin", "name": "removable", "planId": remove.PlanID, "scope": "global"})
	if done.Status != "done" || !done.Applied {
		t.Fatalf("removal = %+v", done)
	}
	if _, found, _ := pluginpkg.FindInstalled(reasonixHome, "removable"); found {
		t.Fatal("approved removal left the package installed")
	}
	if len(audited) < 2 {
		t.Fatalf("audit events = %+v, want install and removal", audited)
	}
	var sawInstall, sawRemove bool
	for _, ev := range audited {
		if ev.Action == "install_plugin_package" && ev.Name == "removable" && ev.Digest != "" {
			sawInstall = true
		}
		if ev.Action == "remove_plugin_package" && ev.Name == "removable" {
			sawRemove = true
		}
	}
	if !sawInstall || !sawRemove {
		t.Fatalf("audit events = %+v, want install+remove", audited)
	}
}

func TestPluginProjectScopeStillInstallsPerUser(t *testing.T) {
	project := testenv.TempDir(t)
	home := testenv.TempDir(t)
	reasonixHome := filepath.Join(home, ".reasonix")
	t.Setenv("REASONIX_HOME", reasonixHome)
	source := testenv.TempDir(t)
	writeFile(t, filepath.Join(source, pluginpkg.NativeManifest), `{"apiVersion":"reasonix.io/plugin/v2","name":"user-only","version":"1.0.0","contributes":{"skills":["skills"]}}`)
	writeFile(t, filepath.Join(source, "skills", "s", "SKILL.md"), "---\nname: s\ndescription: s\n---\nS")
	tl := NewTool(Options{ProjectRoot: project, HomeDir: home, RequireApprovedPlan: true})
	args := map[string]any{"source": source, "kind": "plugin", "scope": "project"}
	plan := execInstall(t, tl, args)
	if len(plan.Actions) != 1 || plan.Actions[0].Scope != "global" {
		t.Fatalf("plan scope = %+v, want global", plan.Actions)
	}
	args["apply"], args["planId"] = true, plan.PlanID
	if done := execInstall(t, tl, args); !done.OK || done.Status != "done" {
		t.Fatalf("apply = %+v", done)
	}
	if _, found, err := pluginpkg.FindInstalled(reasonixHome, "user-only"); err != nil || !found {
		t.Fatalf("package not installed in user state: found=%t err=%v", found, err)
	}
	if entries, err := os.ReadDir(project); err == nil {
		for _, e := range entries {
			if e.Name() == "user-only" || e.Name() == "plugin-packages.json" {
				t.Fatalf("plugin install wrote into the workspace: %s", e.Name())
			}
		}
	}
}
