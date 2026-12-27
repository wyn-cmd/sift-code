package anthropic

import (
	"slices"
	"testing"

	"reasonix/internal/contract/provider"
)

func effortClient(t *testing.T, base, model string, extra map[string]any) *client {
	t.Helper()
	p, err := New(provider.Config{Name: "p", BaseURL: base, Model: model, APIKey: "k", Extra: extra})
	if err != nil {
		t.Fatal(err)
	}
	return p.(*client)
}

const deepSeekBase = "https://api.deepseek.com/anthropic"

func TestDeepSeekListsTheDepthsARequestMayCarry(t *testing.T) {
	menu := []string{"disabled", "low", "high", "max"}
	cases := []struct {
		name, base, model string
		extra             map[string]any
		want              []string
	}{
		{"flash", deepSeekBase, "deepseek-flash", map[string]any{"thinking": "enabled", "effort": "low", "supported_efforts": menu}, []string{"low", "high", "max"}},
		{"declared ladder narrows", deepSeekBase, "deepseek-flash", map[string]any{"thinking": "enabled", "supported_efforts": []string{"low", "high"}}, []string{"low", "high"}},
		{"pro has no low", deepSeekBase, "deepseek-v4-pro", map[string]any{"thinking": "enabled"}, []string{"high", "max"}},
		{"thinking off", deepSeekBase, "deepseek-flash", map[string]any{"thinking": "disabled"}, nil},
		{"effort off", deepSeekBase, "deepseek-flash", map[string]any{"thinking": "enabled", "effort": "disabled"}, nil},
		{"native anthropic reads no override", "https://api.anthropic.com", "claude-opus-5-6", map[string]any{"thinking": "adaptive", "effort": "low"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := effortClient(t, tc.base, tc.model, tc.extra).RequestEfforts(); !slices.Equal(got, tc.want) {
				t.Fatalf("RequestEfforts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestADeeperRequestGetsThatDepthsOutputBudget(t *testing.T) {
	low := map[string]any{"thinking": "enabled", "effort": "low"}
	c := effortClient(t, deepSeekBase, "deepseek-flash", low)
	budget := func(c *client, req provider.Request) int { return c.buildRequest(t.Context(), req).MaxTokens }
	if got := budget(c, provider.Request{}); got != provider.DefaultReasoningOutputTokens {
		t.Fatalf("built effort budget = %d", got)
	}
	if got := budget(c, provider.Request{EffortOverride: "max"}); got != provider.DefaultHighReasoningOutputTokens {
		t.Fatalf("max budget = %d, want the high-reasoning one", got)
	}
	if got := budget(c, provider.Request{EffortOverride: "max", MaxTokens: 512}); got != 512 {
		t.Fatalf("a named budget became %d", got)
	}
	fixed := effortClient(t, deepSeekBase, "deepseek-flash", map[string]any{"thinking": "enabled", "effort": "low", "max_output_tokens": 9000})
	if got := budget(fixed, provider.Request{EffortOverride: "max"}); got != 9000 {
		t.Fatalf("a configured budget became %d", got)
	}
}
