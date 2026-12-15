package config

import "testing"

func TestNoneProtocolSendsNoEffortOnAnthropic(t *testing.T) {
	e := &ProviderEntry{
		Name: "p", Kind: "anthropic", BaseURL: "https://api.anthropic.com", Model: "claude-opus-4-8",
		ReasoningProtocol: "none", Effort: "high", SupportedEfforts: []string{"low", "high"},
	}
	if got := EffectiveEffort(e); got != "" {
		t.Fatalf("EffectiveEffort = %q under reasoning_protocol=none, want none sent", got)
	}
}
