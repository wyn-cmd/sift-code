//go:build realbin

package boot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"reasonix/internal/contract/event"
	"reasonix/internal/contract/provider"
	"reasonix/internal/ext/mcpsetup"
	"reasonix/internal/ext/plugin"
)

// netboxCallProvider asks for one NetBox lookup on the first turn, then stops.
type netboxCallProvider struct {
	mu   sync.Mutex
	reqs []provider.Request
}

func (p *netboxCallProvider) Name() string { return "sift-netbox-realbin" }

func (p *netboxCallProvider) Stream(_ context.Context, req provider.Request) (<-chan provider.Chunk, error) {
	p.mu.Lock()
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()
	ch := make(chan provider.Chunk, 2)
	if len(req.Messages) > 0 && req.Messages[len(req.Messages)-1].Role == provider.RoleUser {
		ch <- provider.Chunk{Type: provider.ChunkToolCall, ToolCall: &provider.ToolCall{ID: "nb-1", Name: "mcp__netbox__netbox_get_objects",
			Arguments: `{"object_type":"dcim.device","filters":{"name":"leaf01"}}`}}
	} else {
		ch <- provider.Chunk{Type: provider.ChunkText, Text: "done"}
	}
	ch <- provider.Chunk{Type: provider.ChunkDone}
	close(ch)
	return ch, nil
}

func (p *netboxCallProvider) requests() []provider.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.reqs)
}

// TestRealNetBoxPresetThroughNetDiag installs the shipped netbox preset entry
// against a live NetBox & the real netbox-mcp-server, then calls it from net-diag.
func TestRealNetBoxPresetThroughNetDiag(t *testing.T) {
	url, token := os.Getenv("SIFT_REALBIN_NETBOX_URL"), os.Getenv("SIFT_REALBIN_NETBOX_TOKEN")
	if url == "" || token == "" {
		t.Skip("SIFT_REALBIN_NETBOX_URL/TOKEN unset; run.sh starts NetBox")
	}
	if os.Getenv("UV_CACHE_DIR") == "" {
		if home, err := os.UserHomeDir(); err == nil {
			t.Setenv("UV_CACHE_DIR", filepath.Join(home, ".cache", "uv"))
		}
	}
	t.Setenv("NETBOX_URL", url)
	t.Setenv("NETBOX_TOKEN", token)
	t.Setenv("NETBOX_VERIFY_SSL", "false")
	preset, err := mcpsetup.LookupPreset("netbox")
	if err != nil {
		t.Fatal(err)
	}
	e := preset.Entry
	var env []string
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range e.Env {
			if !yield(k) {
				return
			}
		}
	}) {
		env = append(env, fmt.Sprintf("%s = %q", k, e.Env[k]))
	}
	rec := &netboxCallProvider{}
	provider.Register("sift-netbox-realbin", func(provider.Config) (provider.Provider, error) { return rec, nil })
	isolateConfigHome(t)
	dir := robustTempDir(t)
	t.Chdir(dir)
	writeUserConfig(t, fmt.Sprintf(`default_model = "test-model"

[codegraph]
enabled = false

[[providers]]
name = "test-model"
kind = "sift-netbox-realbin"
model = "x"

[[plugins]]
name = %q
command = %q
args = [%q]
read_only = %t
load = %q
env = { %s }
`, e.Name, e.Command, e.Args[0], e.ReadOnly, e.Load, strings.Join(env, ", ")))
	approveWorkspace(t, dir)

	// The first session caches the schema, as mcp add does at install.
	ctrl, err := Build(context.Background(), Options{Sink: event.Discard, resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	waitForMCPServer(t, ctrl.Host(), "netbox")
	ctrl.Close()

	ctrl, err = Build(context.Background(), Options{Sink: event.Discard, AgentComposition: "builtin:net-diag", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer ctrl.Close()
	// uvx resolves the pinned server on every start, which outlasts the 5s first-call grace;
	// wait for its tool list, not just its handshake.
	deadline := time.Now().Add(90 * time.Second)
	for !slices.ContainsFunc(ctrl.Host().Servers(), func(s plugin.ServerStatus) bool { return s.Name == "netbox" && s.Tools > 0 }) {
		if time.Now().After(deadline) {
			t.Fatal("netbox never connected")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := ctrl.Run(context.Background(), "which devices are in sg1?"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	reqs := rec.requests()
	names := requestToolNames(reqs[0])
	for _, want := range []string{"mcp__netbox__netbox_get_objects", "mcp__netbox__netbox_search_objects", "osquery_query"} {
		if !slices.Contains(names, want) {
			t.Errorf("net-diag schema lacks %s: %v", want, names)
		}
	}
	results := effectToolResults(reqs[len(reqs)-1])
	if len(results) != 1 || !strings.Contains(results[0], "leaf01") || !strings.Contains(results[0], "Arista") {
		t.Fatalf("NetBox call results = %q", results)
	}
	if strings.Contains(results[0], token) {
		t.Error("the NetBox token reached the model")
	}
	t.Logf("net-diag NetBox result: %.300s", results[0])
}
