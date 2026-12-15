package config

import (
	"testing"
)

func TestMiniMaxSavedChoicesSurvivePresetBackfill(t *testing.T) {
	preset, _ := CuratedProviderPreset("minimax-cn-api")
	entry := preset.Entries[0]
	entry.Models = []string{"MiniMax-M2.7", "user-model"}
	entry.Default = "MiniMax-M2.7"
	entry.ContextWindow = 123456
	entry.ExtraBody = map[string]any{"user_flag": true}
	cfg := Config{Providers: []ProviderEntry{entry}}
	upgradeShippedPresets(&cfg)
	for _, model := range []string{"MiniMax-M2.7", "user-model"} {
		resolved, ok := cfg.ResolveModel(entry.Name + "/" + model)
		if !ok || resolved.Model != model || resolved.ContextWindow != 123456 || resolved.ExtraBody["user_flag"] != true {
			t.Fatalf("saved model changed: %+v", resolved)
		}
	}
	if cfg.Providers[0].DefaultModel() != "MiniMax-M2.7" {
		t.Fatal("saved default was silently replaced")
	}
}
