package tui

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"reasonix/internal/contract/eventwire"
)

func TestApprovalPanelShowsInstallPreviewRowsAndHighRisk(t *testing.T) {
	m, _ := testModel(t)
	preview, _ := json.Marshal(map[string]any{
		"title": "Install plugin package demo",
		"rows": []map[string]string{
			{"label": "Name", "value": "demo"},
			{"label": "Version", "value": "1.0.0"},
			{"label": "Source", "value": "/tmp/demo"},
			{"label": "Content digest", "value": "sha256:abc"},
			{"label": "Skills", "value": "1 (greet)"},
		},
		"highRisk": []string{"registers shell hooks that execute during Reasonix sessions"},
	})
	apply(m, eventwire.Event{Kind: "approval_request", Approval: &eventwire.Approval{
		ID: "p1", Tool: "install_source", Subject: "high:sha256:abc", Preview: preview,
	}})
	it := m.tr.OpenPrompt()
	if it == nil {
		t.Fatal("approval did not open a prompt")
	}
	text := ansi.Strip(strings.Join(m.approvalPanel(it), "\n"))
	for _, want := range []string{"Install plugin package demo", "Version: 1.0.0", "sha256:abc", "Skills: 1 (greet)", "registers shell hooks"} {
		if !strings.Contains(text, want) {
			t.Errorf("approval panel missing %q:\n%s", want, text)
		}
	}
}
