package boot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"reasonix/internal/contract/config"
	"reasonix/internal/contract/event"
)

func TestOnlyDefaultLowEffortOnDeepSeekIsRaised(t *testing.T) {
	flash := config.ProviderEntry{
		Kind: "anthropic", BaseURL: "https://api.deepseek.com/anthropic", Model: "deepseek-flash", Thinking: "enabled",
		SupportedEfforts: []string{"disabled", "low", "high", "max"}, DefaultEffort: "low",
	}
	with := func(edit func(*config.ProviderEntry)) *config.ProviderEntry {
		e := flash
		edit(&e)
		return &e
	}
	on, off := config.Default(), config.Default()
	on.Agent.AdaptiveEffort = true
	cases := []struct {
		name  string
		cfg   *config.Config
		entry *config.ProviderEntry
		want  string
	}{
		{"default flash", on, &flash, "max"},
		{"off by default", off, &flash, ""},
		{"the user chose low", on, with(func(e *config.ProviderEntry) { e.Effort = "low" }), ""},
		{"default is high", on, with(func(e *config.ProviderEntry) { e.DefaultEffort = "high" }), ""},
		{"another vendor", on, with(func(e *config.ProviderEntry) { e.BaseURL = "https://relay.example/anthropic" }), ""},
	}
	for _, tc := range cases {
		if got := escalatedEffort(tc.cfg, tc.entry); got != tc.want {
			t.Errorf("%s: escalatedEffort = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestARunWhoseChangesKeepFailingReachesTheProviderAtMaxOnlyWhenAsked(t *testing.T) {
	low := []string{"low", "low", "low", "low", "low"}
	if got := effortsOfAFailingRun(t, ""); !slices.Equal(got, low) {
		t.Errorf("by default: efforts on the wire = %v, want %v", got, low)
	}
	raised := []string{"low", "low", "low", "low", "max"}
	if got := effortsOfAFailingRun(t, "[agent]\nadaptive_effort = true\n"); !slices.Equal(got, raised) {
		t.Errorf("opted in: efforts on the wire = %v, want %v", got, raised)
	}
}

// effortsOfAFailingRun reads the effort of the first five requests off the wire
// of a really assembled run whose edits keep failing a check the shell ran.
func effortsOfAFailingRun(t *testing.T, userConfig string) []string {
	t.Helper()
	dir := isolateConfigHome(t)
	userPath := config.UserConfigPath()
	if err := os.MkdirAll(filepath.Dir(userPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userPath, []byte(userConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEEPSEEK_API_KEY", "fake")
	writeFile(t, dir, "go.mod", "module probe\n\ngo 1.26\n")
	writeFile(t, dir, "probe_test.go", "package probe\n\nimport \"testing\"\n\nfunc TestProbe(t *testing.T) { t.Fatal(\"no\") }\n")

	type toolCall struct {
		name string
		args map[string]any
	}
	edit := func(n int) toolCall {
		return toolCall{"write_file", map[string]any{"path": filepath.Join(dir, fmt.Sprintf("f%d.go", n)), "content": "package probe\n"}}
	}
	check := toolCall{"bash", map[string]any{"command": "go test ./..."}}
	script := []toolCall{edit(1), check, edit(2), check}

	var mu sync.Mutex
	var efforts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			OutputConfig struct {
				Effort string `json:"effort"`
			} `json:"output_config"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		mu.Lock()
		step := len(efforts)
		efforts = append(efforts, body.OutputConfig.Effort)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		send := func(kind string, payload map[string]any) {
			payload["type"] = kind
			raw, _ := json.Marshal(payload)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, raw)
		}
		send("message_start", map[string]any{"message": map[string]any{"id": "m", "role": "assistant", "usage": map[string]any{"input_tokens": 10}}})
		stop := "end_turn"
		if step < len(script) {
			stop = "tool_use"
			args, _ := json.Marshal(script[step].args)
			send("content_block_start", map[string]any{"index": 0, "content_block": map[string]any{"type": "tool_use", "id": fmt.Sprintf("t%d", step), "name": script[step].name, "input": map[string]any{}}})
			send("content_block_delta", map[string]any{"index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": string(args)}})
		} else {
			send("content_block_start", map[string]any{"index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
			send("content_block_delta", map[string]any{"index": 0, "delta": map[string]any{"type": "text_delta", "text": "It still fails."}})
		}
		send("content_block_stop", map[string]any{"index": 0})
		send("message_delta", map[string]any{"delta": map[string]any{"stop_reason": stop}, "usage": map[string]any{"output_tokens": 5}})
		send("message_stop", map[string]any{})
	}))
	defer srv.Close()

	// request_url moves the traffic; base_url is what says which vendor this is.
	writeFile(t, dir, "reasonix.toml", fmt.Sprintf(`
default_model = "ds/deepseek-flash"
[codegraph]
enabled = false
[sandbox]
bash = "off"
[[providers]]
name = "ds"
kind = "anthropic"
base_url = "https://api.deepseek.com/anthropic"
request_url = "%s"
api_key_env = "DEEPSEEK_API_KEY"
models = ["deepseek-flash"]
thinking = "enabled"
model_overrides = { "deepseek-flash" = { supported_efforts = ["low", "high", "max"], default_effort = "low" } }
`, srv.URL))
	approveWorkspace(t, dir)
	ctrl, err := Build(context.Background(), Options{Model: "ds/deepseek-flash", WorkspaceRoot: dir, MaxSteps: 8, Sink: event.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.Run(context.Background(), "make the test pass")

	if _, err := os.Stat(filepath.Join(dir, "f2.go")); err != nil {
		t.Fatalf("the scripted edits did not land: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	return efforts[:min(5, len(efforts))]
}
