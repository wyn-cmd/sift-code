package config

import (
	"slices"
	"testing"
)

func TestDeepSeekAnthropicPresetIsOptionalAndModelScoped(t *testing.T) {
	preset, ok := CuratedProviderPreset("deepseek-anthropic")
	if !ok || len(preset.Entries) != 1 {
		t.Fatalf("DeepSeek Anthropic preset = %+v, want one entry", preset)
	}
	entry := preset.Entries[0]
	if entry.Kind != "anthropic" || entry.BaseURL != deepSeekAnthropicBaseURL || entry.Default != DeepSeekFlashModel || entry.Thinking != "enabled" || !EffectiveWebSearch(&entry) || entry.Vision || entry.APIKeyEnv != "DEEPSEEK_API_KEY" {
		t.Fatalf("DeepSeek Anthropic preset entry = %+v", entry)
	}
	var cfg Config
	if err := cfg.UpsertProvider(entry); err != nil {
		t.Fatalf("UpsertProvider: %v", err)
	}
	flash, ok := cfg.ResolveModel("deepseek-anthropic/" + DeepSeekFlashModel)
	if !ok {
		t.Fatal("Flash model did not resolve")
	}
	pro, ok := cfg.ResolveModel("deepseek-anthropic/" + deepSeekProModel)
	if !ok {
		t.Fatal("Pro model did not resolve")
	}
	if cap := EffortCapabilityForEntry(flash); cap.Default != "high" || !containsString(cap.Levels, "disabled") || !containsString(cap.Levels, "low") || !containsString(cap.Levels, "max") {
		t.Fatalf("Flash effort capability = %+v", cap)
	}
	if got, err := NormalizeEffort(flash, "low"); err != nil || got != "low" {
		t.Fatalf("Flash low effort = %q/%v, want low/nil", got, err)
	}
	if cap := EffortCapabilityForEntry(pro); cap.Default != "high" || containsString(cap.Levels, "low") || !containsString(cap.Levels, "max") {
		t.Fatalf("Pro effort capability = %+v", cap)
	}
}

func TestDeepSeekResponsesPresetMatchesOfficialSupport(t *testing.T) {
	preset, ok := CuratedProviderPreset("deepseek-responses")
	if !ok || len(preset.Entries) != 1 {
		t.Fatalf("deepseek responses preset = %+v, found=%v", preset, ok)
	}
	entry := preset.Entries[0]
	if entry.Kind != "responses" || entry.BaseURL != "https://api.deepseek.com" || entry.ResponsesMode != "stateless" {
		t.Fatalf("deepseek responses endpoint = %+v", entry)
	}
	if len(entry.Models) != 1 || entry.Models[0] != DeepSeekFlashModel || entry.Default != DeepSeekFlashModel {
		t.Fatalf("deepseek responses models = %v default=%q", entry.Models, entry.Default)
	}
	if entry.ModelsURL != "" {
		t.Fatalf("deepseek responses models URL = %q, want static supported-model list", entry.ModelsURL)
	}
	if !EffectiveWebSearch(&entry) || entry.Vision || !slices.Equal(entry.VisionModels, []string{DeepSeekFlashModel}) {
		t.Fatalf("deepseek responses capabilities = web_search:%t vision:%t vision_models:%v", EffectiveWebSearch(&entry), entry.Vision, entry.VisionModels)
	}
}

func TestTokenRhythmPresetMatchesPublicAPIIntegration(t *testing.T) {
	preset, ok := CuratedProviderPreset("token-rhythm")
	if !ok || len(preset.Entries) != 1 {
		t.Fatalf("Token Rhythm preset = %+v, want one entry", preset)
	}
	if preset.Label != "Token Rhythm" || preset.KeyEnv != "TOKEN_RHYTHM_API_KEY" {
		t.Fatalf("Token Rhythm identity = label %q key %q", preset.Label, preset.KeyEnv)
	}
	entry := preset.Entries[0]
	if entry.Kind != "openai" || entry.BaseURL != "https://tokenrhythm.studio/v1" || entry.ModelsURL != "https://tokenrhythm.studio/v1/models" {
		t.Fatalf("Token Rhythm endpoint mismatch: %+v", entry)
	}
	if entry.DefaultModel() != "deepseek-v4-flash" || !entry.HasModel("qwen3.8-max") || entry.HasModel("qwen-image-2.0") {
		t.Fatalf("Token Rhythm chat catalog mismatch: models=%v default=%q", entry.Models, entry.DefaultModel())
	}

	var cfg Config
	if err := cfg.UpsertProvider(entry); err != nil {
		t.Fatalf("upsert Token Rhythm preset: %v", err)
	}
	deepseek, ok := cfg.ResolveModel("token-rhythm/deepseek-v4-flash")
	if !ok || deepseek.ContextWindow != 1_000_000 || ReasoningProtocolForEntry(deepseek) != ReasoningProtocolDeepSeek {
		t.Fatalf("Token Rhythm DeepSeek capability mismatch: %+v", deepseek)
	}
	kimi, ok := cfg.ResolveModel("token-rhythm/kimi-k2.7-code")
	if !ok || kimi.ContextWindow != 256_000 || !EffectiveVision(kimi) {
		t.Fatalf("Token Rhythm Kimi capability mismatch: %+v", kimi)
	}
	glm, ok := cfg.ResolveModel("token-rhythm/glm-5.1")
	if !ok || glm.ContextWindow != 200_000 || EffectiveVision(glm) || ReasoningProtocolForEntry(glm) != ReasoningProtocolGLM {
		t.Fatalf("Token Rhythm GLM capability mismatch: %+v", glm)
	}
	glmCap := EffortCapabilityForEntry(glm)
	if !glmCap.Supported || glmCap.Default != "enabled" || !stringSlicesEqual(glmCap.Levels, []string{"auto", "enabled", "disabled"}) {
		t.Fatalf("Token Rhythm GLM effort mismatch: %+v", glmCap)
	}
	flash0731, ok := cfg.ResolveModel("token-rhythm/deepseek-v4-flash-0731")
	if !ok || ReasoningProtocolForEntry(flash0731) != ReasoningProtocolDeepSeek {
		t.Fatalf("Token Rhythm DeepSeek 0731 protocol mismatch: %+v", flash0731)
	}
	flashCap := EffortCapabilityForEntry(flash0731)
	if !flashCap.Supported || flashCap.Default != "high" || !stringSlicesEqual(flashCap.Levels, []string{"auto", "disabled", "low", "high", "max"}) {
		t.Fatalf("Token Rhythm DeepSeek 0731 effort mismatch: %+v", flashCap)
	}
}

func TestCuratedProviderPresetsStepFunUsesOfficialBaseURLs(t *testing.T) {
	tests := []struct {
		id      string
		kind    string
		baseURL string
	}{
		{
			id:      "stepfun",
			kind:    "openai",
			baseURL: "https://api.stepfun.com/step_plan/v1",
		},
		{
			id:      "stepfun-anthropic",
			kind:    "anthropic",
			baseURL: "https://api.stepfun.com/step_plan",
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			preset, ok := CuratedProviderPreset(tt.id)
			if !ok {
				t.Fatalf("missing preset %q", tt.id)
			}
			if len(preset.Entries) != 1 {
				t.Fatalf("preset %q has %d entries, want 1", tt.id, len(preset.Entries))
			}
			entry := preset.Entries[0]
			if entry.Kind != tt.kind {
				t.Fatalf("preset %q kind = %q, want %q", tt.id, entry.Kind, tt.kind)
			}
			if entry.BaseURL != tt.baseURL {
				t.Fatalf("preset %q base_url = %q, want %q", tt.id, entry.BaseURL, tt.baseURL)
			}
		})
	}
}

func TestCuratedProviderPresetReturnsDeepCopy(t *testing.T) {
	preset, ok := CuratedProviderPreset("minimax-cn-api")
	if !ok {
		t.Fatal("missing minimax-cn-api preset")
	}
	preset.Entries[0].Models[0] = "mutated"
	preset.Entries[0].ExtraBody["reasoning_split"] = false
	preset.Entries[0].PresetID = "mutated"

	fresh, ok := CuratedProviderPreset("minimax-cn-api")
	if !ok {
		t.Fatal("missing fresh minimax-cn-api preset")
	}
	if got := fresh.Entries[0].Models[0]; got != "MiniMax-M3.1-Flash" {
		t.Fatalf("fresh minimax first model = %q, want MiniMax-M3.1-Flash", got)
	}
	if got, _ := fresh.Entries[0].ExtraBody["reasoning_split"].(bool); !got {
		t.Fatalf("fresh minimax reasoning_split = %v, want true", fresh.Entries[0].ExtraBody["reasoning_split"])
	}
	if got := fresh.Entries[0].PresetID; got != "minimax-cn-api" {
		t.Fatalf("fresh minimax preset_id = %q, want minimax-cn-api", got)
	}

	qwen, ok := CuratedProviderPreset("qwen-cn")
	if !ok {
		t.Fatal("missing qwen-cn preset")
	}
	qwen.Entries[0].ModelOverrides["glm-5"] = ProviderModelOverride{ContextWindow: 1}
	freshQwen, ok := CuratedProviderPreset("qwen-cn")
	if !ok {
		t.Fatal("missing fresh qwen-cn preset")
	}
	if got := freshQwen.Entries[0].ModelOverrides["glm-5"].ContextWindow; got != 202_752 {
		t.Fatalf("fresh qwen glm-5 context window = %d, want 202752", got)
	}
}

func TestGlmPresetsDeclareTheOfficialContextWindow(t *testing.T) {
	// Zhipu documents a 1M-token context for GLM-5.2 and GLM-5.3, declared at
	// the entry level so the added GLM-5.3 models resolve to it.
	// https://docs.z.ai/guides/llm/glm-5.3
	for _, id := range []string{"glm-cn", "zai-global", "glm-coding-plan-cn", "zai-coding-plan-global"} {
		preset, ok := CuratedProviderPreset(id)
		if !ok || len(preset.Entries) != 1 {
			t.Fatalf("missing preset %q", id)
		}
		entry := preset.Entries[0]
		for _, model := range []string{"glm-5.2", "glm-5.3", "glm-5.3-flash"} {
			if !entry.HasModel(model) {
				t.Fatalf("preset %q is missing %s", id, model)
			}
			resolved := entry
			resolved.Model = model
			if window, ok := ResolvedContextWindow(&resolved); !ok || window != 1_000_000 {
				t.Fatalf("preset %q %s window = %d/%v, want 1000000", id, model, window, ok)
			}
		}
	}
}
