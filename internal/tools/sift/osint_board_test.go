package sift

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestOsintBoardLifecycle(t *testing.T) {
	root := testenv.TempDir(t)
	tool := newOsintBoardTool(root)
	ctx := context.Background()

	run := func(v map[string]any) string {
		t.Helper()
		b, _ := json.Marshal(v)
		out, err := tool.Execute(ctx, b)
		if err != nil {
			t.Fatalf("Execute(%v): %v", v["action"], err)
		}
		return out
	}

	run(map[string]any{
		"action": "add_asset", "target": "example.com", "kind": "subdomain",
		"value": "api.example.com", "status": "fact", "source": "crt.sh", "evidence": "2 certs",
	})
	run(map[string]any{
		"action": "add_pivot", "from": "example.com", "via": "osint_lookup ct",
		"to": "api.example.com", "result": "hit",
	})
	run(map[string]any{
		"action": "note", "kind": "hypothesis", "summary": "api.example.com may expose OpenAPI spec",
	})

	status := run(map[string]any{"action": "status"})
	if !strings.Contains(status, "1 assets, 1 pivots, 1 notes") || !strings.Contains(status, "fact=1") {
		t.Errorf("unexpected status:\n%s", status)
	}
	listed := run(map[string]any{"action": "list", "kind": "subdomain"})
	if !strings.Contains(listed, "api.example.com") {
		t.Errorf("expected api.example.com in list:\n%s", listed)
	}
	run(map[string]any{"action": "export"})
	md, err := os.ReadFile(filepath.Join(root, osintInventoryRel))
	if err != nil {
		t.Fatalf("reading exported inventory: %v", err)
	}
	if !strings.Contains(string(md), "api.example.com") || !strings.Contains(string(md), "Pivot Trail") {
		t.Errorf("unexpected markdown:\n%s", md)
	}
}
