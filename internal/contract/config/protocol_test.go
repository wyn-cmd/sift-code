package config

import (
	"slices"
	"testing"

	_ "reasonix/internal/model/anthropic"
	_ "reasonix/internal/model/gemini"
	_ "reasonix/internal/model/openai"
	_ "reasonix/internal/model/responses"
)

func TestProtocolsDiscoveredAsGroupsWiresByTheirListing(t *testing.T) {
	openai := ProtocolsDiscoveredAs("openai")
	if !slices.Contains(openai, "openai") || !slices.Contains(openai, "responses") {
		t.Fatalf("openai listing offers %v, want the chat wire beside the Responses API", openai)
	}
	if slices.Contains(openai, "anthropic") {
		t.Fatalf("openai listing offers %v, which reaches a different chat contract", openai)
	}
	if got := ProtocolsDiscoveredAs("nonesuch"); got != nil {
		t.Fatalf("unknown kind discovered as %v, want nothing", got)
	}
}

func TestCanListModelsFollowsTheDeclaredDiscovery(t *testing.T) {
	for kind, want := range map[string]bool{
		"openai": true, "responses": true, "anthropic": true, "dashscope-responses": true,
		"typesafe": false, "made-up": true,
	} {
		if got := CanListModels(&ProviderEntry{Kind: kind}); got != want {
			t.Errorf("CanListModels(%q) = %v, want %v", kind, got, want)
		}
	}
	if CanListModels(nil) {
		t.Error("a missing entry has no listing")
	}
}
