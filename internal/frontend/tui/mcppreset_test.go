package tui

import (
	"strings"
	"testing"
)

const presetList = `{"presets":[{"name":"netbox","transport":"stdio","command":"uvx","args":["netbox-mcp-server@1.5.1"],
 "displayCommand":"uvx","displayArgs":["netbox-mcp-server@1.5.1"],"displayEnv":{"NETBOX_TOKEN":"<redacted>"},
 "preset":"netbox","summary":"NetBox Labs netbox-mcp-server 1.5.1 (read-only IPAM)","readOnly":true}]}`

const presetListMissing = `{"presets":[{"name":"netbox","transport":"stdio","command":"uvx","args":["netbox-mcp-server@1.5.1"],
 "displayCommand":"uvx","displayArgs":["netbox-mcp-server@1.5.1"],
 "preset":"netbox","summary":"NetBox read-only","readOnly":true,"missingEnv":["NETBOX_TOKEN"]}]}`

func TestMCPPresetPickerReviewsThenInstallsByName(t *testing.T) {
	m, k := mcpAddRig(t, map[string]any{"GET /mcp/presets": rawJSON(presetList),
		"POST /mcp/install": map[string]any{"name": "netbox", "state": "ready", "toolCount": 7, "action": "none"}})
	run(m, keyRune(m, 'p'))
	v := m.View().Content
	for _, want := range []string{"MCP presets", "netbox", "read-only IPAM"} {
		if !strings.Contains(v, want) {
			t.Fatalf("picker lacks %q:\n%s", want, v)
		}
	}
	run(m, press(m, "enter"))
	v = m.View().Content
	for _, want := range []string{"uvx netbox-mcp-server@1.5.1", "preset netbox: version pinned, read-only tools only"} {
		if !strings.Contains(v, want) {
			t.Fatalf("review lacks %q:\n%s", want, v)
		}
	}
	if strings.Contains(k.seen(), "/mcp/install") {
		t.Fatal("a preset installed before it was confirmed")
	}
	run(m, keyRune(m, 'y'))
	calls := k.seen()
	if !strings.Contains(calls, `"preset":"netbox"`) || !strings.Contains(calls, `"scope":"user"`) {
		t.Fatalf("install did not name the preset at user scope:\n%s", calls)
	}
	if got := queueLastNotice(m); !strings.Contains(got, "netbox") || !strings.Contains(got, "7") {
		t.Fatalf("notice = %q", got)
	}
}

func TestMCPPresetWithMissingEnvCannotBeInstalledFromTheReview(t *testing.T) {
	m, k := mcpAddRig(t, map[string]any{"GET /mcp/presets": rawJSON(presetListMissing)})
	run(m, keyRune(m, 'p'))
	run(m, press(m, "enter"))
	v := m.View().Content
	if !strings.Contains(v, "not set: NETBOX_TOKEN") || strings.Contains(v, "y install for all your projects") {
		t.Fatalf("review should name the missing variable and offer no install keys:\n%s", v)
	}
	for _, key := range []rune{'y', 'l', 'p'} {
		run(m, keyRune(m, key))
	}
	if strings.Contains(k.seen(), "/mcp/install") {
		t.Fatalf("installed a preset that cannot start:\n%s", k.seen())
	}
}

func TestMCPPresetPickerEscGoesBackToTheList(t *testing.T) {
	m, k := mcpAddRig(t, map[string]any{"GET /mcp/presets": rawJSON(presetList)})
	run(m, keyRune(m, 'p'))
	run(m, press(m, "esc"))
	if m.mcp == nil || m.mcp.presets != nil || m.mcp.review != nil {
		t.Fatalf("esc did not return to the server list: %+v", m.mcp)
	}
	if !strings.Contains(m.View().Content, "docs") {
		t.Fatalf("server list not shown:\n%s", m.View().Content)
	}
	if strings.Contains(k.seen(), "/mcp/install") {
		t.Fatal("esc installed")
	}
}

func TestMCPPresetPickerOpensFromTheEmptyList(t *testing.T) {
	m, _ := queueModel(t, map[string]any{"GET /mcp": map[string]any{"servers": []any{}}, "GET /mcp/presets": rawJSON(presetList)})
	queueSend(m, "/mcp")
	run(m, keyRune(m, 'p'))
	if m.mcp == nil || m.mcp.presets == nil || !strings.Contains(m.View().Content, "netbox") {
		t.Fatalf("p on the empty list did not open the presets:\n%s", m.View().Content)
	}
}

func TestMCPPresetPickerWithNoPresetsSaysSo(t *testing.T) {
	m, _ := mcpAddRig(t, map[string]any{"GET /mcp/presets": map[string]any{"presets": []any{}}})
	run(m, keyRune(m, 'p'))
	if m.mcp.presets != nil {
		t.Fatal("an empty picker opened")
	}
	if got := queueLastNotice(m); !strings.Contains(got, "no MCP presets") {
		t.Fatalf("notice = %q", got)
	}
}

func TestMCPInstallThatFailedIsReportedAsAFailure(t *testing.T) {
	m, _ := mcpAddRig(t, map[string]any{"POST /mcp/install": map[string]any{"name": "acme", "state": "issue", "action": "retry", "message": "handshake failed"}})
	startAdd(m, "npx -y @acme/mcp")
	run(m, keyRune(m, 'y'))
	got := queueLastNotice(m)
	if !strings.Contains(got, "could not install") || !strings.Contains(got, "handshake failed") || strings.Contains(got, "installed but") {
		t.Fatalf("notice = %q", got)
	}
}
