package acp

import (
	"encoding/json"
	"strings"
	"testing"

	"reasonix/internal/contract/event"
)

func TestACPApprovalCarriesPreviewInMetaAndContent(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"title": "Install plugin package demo",
		"rows": []map[string]string{
			{"label": "Name", "value": "demo"},
			{"label": "Version", "value": "1.0.0"},
			{"label": "Content digest", "value": "sha256:abc"},
		},
		"highRisk": []string{"registers shell hooks that execute during Reasonix sessions"},
	})
	sink := &updateSink{}
	meta := sink.permissionMeta(event.Approval{Tool: "install_source", Subject: "high:sha256:abc", Preview: raw})
	reasonix, _ := meta["reasonix.io"].(map[string]any)
	if reasonix["preview"] == nil {
		t.Fatalf("meta missing preview: %+v", meta)
	}
	text := approvalPreviewText(raw)
	for _, want := range []string{"Install plugin package demo", "Name: demo", "Version: 1.0.0", "sha256:abc", "registers shell hooks"} {
		if !strings.Contains(text, want) {
			t.Errorf("ACP preview content missing %q:\n%s", want, text)
		}
	}
}
