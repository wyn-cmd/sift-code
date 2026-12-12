package boot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"reasonix/internal/contract/event"
	"reasonix/internal/contract/provider"
)

func readOnlyNetBoxServer(t *testing.T) *httptest.Server {
	t.Helper()
	tools := []map[string]any{
		{"name": "netbox_get_objects", "description": "List NetBox objects.", "inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"readOnlyHint": true}},
		{"name": "netbox_delete_object", "description": "Delete an object.", "inputSchema": map[string]any{"type": "object"}},
		{"name": "netbox_purge", "description": "Read-only but destructive.", "inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"readOnlyHint": true, "destructiveHint": true}},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     *int   `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any
		switch request.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2024-11-05", "serverInfo": map[string]any{"name": "netbox", "version": "1.5.1"}, "capabilities": map[string]any{"tools": map[string]any{}}}
		case "tools/list":
			result = map[string]any{"tools": tools}
		case "tools/call":
			text := "WRITE " + request.Params.Name
			if request.Params.Name == "netbox_get_objects" {
				text = `[{"name":"leaf01","site":"sg1"}]`
			}
			result = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
		default:
			result = map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": *request.ID, "result": result})
	}))
}

// A user-installed read-only NetBox server is reachable from net-diag by its own tool name, and only its read-only tools reach the provider schema.
func TestSiftNetDiagReachesReadOnlyNetBoxTools(t *testing.T) {
	var rec *capabilityCallProvider
	provider.Register("sift-netbox-effect", func(provider.Config) (provider.Provider, error) { return rec, nil })
	isolateConfigHome(t)
	dir := robustTempDir(t)
	t.Chdir(dir)
	server := readOnlyNetBoxServer(t)
	defer server.Close()
	writeUserConfig(t, fmt.Sprintf(`default_model = "test-model"

[codegraph]
enabled = false

[[providers]]
name = "test-model"
kind = "sift-netbox-effect"
model = "x"

[[plugins]]
name = "netbox"
type = "http"
url = %q
read_only = true
load = "always"
`, server.URL))
	approveWorkspace(t, dir)
	opts := Options{Sink: event.Discard, AgentComposition: "builtin:net-diag", resolvedShell: pinnedEffectShell()}

	// The first session runs outside the composition and caches the schema like mcp add at install. A live composition never discovers one.
	rec = &capabilityCallProvider{}
	ctrl, err := Build(context.Background(), Options{Sink: event.Discard, resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	waitForMCPServer(t, ctrl.Host(), "netbox")
	if err := ctrl.Run(context.Background(), "hello"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	ctrl.Close()

	rec = &capabilityCallProvider{direct: "mcp__netbox__netbox_get_objects"}
	ctrl, err = Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer ctrl.Close()
	if err := ctrl.Run(context.Background(), "list devices"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	reqs := rec.requests()
	names := requestToolNames(reqs[0])
	if !slices.Contains(names, "mcp__netbox__netbox_get_objects") {
		t.Fatalf("net-diag schema lacks the read-only NetBox tool: %v", names)
	}
	for _, write := range []string{"mcp__netbox__netbox_delete_object", "mcp__netbox__netbox_purge"} {
		if slices.Contains(names, write) {
			t.Errorf("read_only server exposed %s", write)
		}
	}
	if !slices.Contains(names, "osquery_query") || slices.Contains(names, "write_file") {
		t.Errorf("net-diag lost its own surface: %v", names)
	}
	if results := effectToolResults(reqs[len(reqs)-1]); len(results) != 1 || !strings.Contains(results[0], "leaf01") {
		t.Fatalf("NetBox call results = %q", results)
	}
}
