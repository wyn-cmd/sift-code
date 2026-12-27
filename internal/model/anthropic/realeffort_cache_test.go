//go:build live

package anthropic

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/provider"
)

// TestRealDeepSeekEffortSwitchKeepsCache measures whether changing the effort of
// one request costs the prompt cache built by requests at another effort.
func TestRealDeepSeekEffortSwitchKeepsCache(t *testing.T) {
	key := os.Getenv("DEEPSEEK_API_KEY")
	if key == "" {
		t.Skip("DEEPSEEK_API_KEY not set: skipping live probe")
	}
	p, err := New(provider.Config{
		Name: "deepseek", BaseURL: "https://api.deepseek.com/anthropic", Model: "deepseek-flash", APIKey: key,
		Extra: map[string]any{"thinking": "enabled", "effort": "low"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	fmt.Fprintf(&body, "run %d\n", time.Now().UnixNano())
	for i := range 1500 {
		fmt.Fprintf(&body, "record %d: warehouse %d holds %d crates\n", i, i*7%113, i*31%997)
	}
	msgs := []provider.Message{
		{Role: provider.RoleSystem, Content: body.String()},
		{Role: provider.RoleUser, Content: "Reply with the word ready."},
	}
	for i, effort := range []string{"low", "low", "high", "high", "low", "max", "max", "low", "high"} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		ch, err := p.Stream(ctx, provider.Request{Messages: msgs, MaxTokens: 400, EffortOverride: effort})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var text, reasoning strings.Builder
		var usage *provider.Usage
		for c := range ch {
			switch c.Type {
			case provider.ChunkText:
				text.WriteString(c.Text)
			case provider.ChunkReasoning:
				reasoning.WriteString(c.Text)
			case provider.ChunkUsage:
				usage = c.Usage
			case provider.ChunkError:
				t.Errorf("request %d: %v", i, c.Err)
			}
		}
		cancel()
		if usage == nil {
			t.Fatalf("request %d reported no usage", i)
		}
		t.Logf("%d effort=%-4s prompt=%d hit=%d miss=%d out=%d", i, effort, usage.PromptTokens, usage.CacheHitTokens, usage.CacheMissTokens, usage.CompletionTokens)
		msgs = append(msgs,
			provider.Message{Role: provider.RoleAssistant, Content: "ready", ReasoningContent: reasoning.String()},
			provider.Message{Role: provider.RoleUser, Content: fmt.Sprintf("Again, step %d.", i)})
		time.Sleep(6 * time.Second)
	}
}
