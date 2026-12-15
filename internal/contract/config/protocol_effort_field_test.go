package config

import (
	"slices"
	"testing"
)

func TestEffortFieldFollowsAliases(t *testing.T) {
	p, ok := ProtocolFor("dashscope-responses")
	if !ok || p.EffortField != "reasoning.effort" {
		t.Fatalf("dashscope-responses resolved to %+v", p)
	}
}

func TestRequestEffortLevelsMatchTheMenuForADeclaredProtocol(t *testing.T) {
	for _, kind := range []string{"openai", "responses"} {
		e := &ProviderEntry{Name: "p", Kind: kind, BaseURL: "https://relay.example.com/v1", Model: "gpt-5.5", ReasoningProtocol: "openai"}
		menu := EffortCapabilityForEntry(e)
		if !menu.Supported {
			t.Fatalf("%s: a declared openai protocol must offer levels", kind)
		}
		got := RequestEffortLevels(e)
		if want := menu.Levels[1:]; !slices.Equal(got, want) {
			t.Errorf("%s: RequestEffortLevels = %v, want the menu without auto %v", kind, got, want)
		}
	}
}

func TestNoneProtocolSendsNoEffortOnAnyKind(t *testing.T) {
	for _, kind := range []string{"openai", "responses"} {
		e := &ProviderEntry{
			Name: "p", Kind: kind, BaseURL: "https://relay.example.com/v1", Model: "gpt-5.5",
			ReasoningProtocol: "none", SupportedEfforts: []string{"low", "high"}, Effort: "high",
		}
		if got := EffectiveEffort(e); got != "" {
			t.Errorf("%s: EffectiveEffort = %q under reasoning_protocol=none, want none sent", kind, got)
		}
	}
}
