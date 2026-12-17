package boot

import (
	"context"
	"testing"

	"reasonix/internal/base/netclient"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/provider"
)

type stubCompactionProvider struct {
	name string
}

func (s *stubCompactionProvider) Name() string { return s.name }
func (s *stubCompactionProvider) Stream(_ context.Context, _ provider.Request) (<-chan provider.Chunk, error) {
	ch := make(chan provider.Chunk)
	close(ch)
	return ch, nil
}

func TestResolveCompactionSummarizer_DeepSeekProUsesFlashWhenAvailable(t *testing.T) {
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
	cfg := &config.Config{
		Providers: []config.ProviderEntry{
			{
				Name:      "deepseek",
				Kind:      "anthropic",
				BaseURL:   "https://api.deepseek.com/anthropic",
				Models:    []string{"deepseek-flash", "deepseek-v4-pro"},
				APIKeyEnv: "DEEPSEEK_API_KEY",
				Thinking:  "enabled",
				Effort:    "high",
			},
		},
	}
	mainEntry, ok := cfg.ResolveModel("deepseek/deepseek-v4-pro")
	if !ok {
		t.Fatal("failed to resolve deepseek-v4-pro")
	}
	mainProv := &stubCompactionProvider{name: "main-pro"}

	got := resolveCompactionSummarizer(cfg, "deepseek/deepseek-v4-pro", mainEntry, mainProv, netclient.ProxySpec{})
	if got == nil {
		t.Fatal("expected non-nil summarizer config")
	}
	if !got.IsDeepSeek {
		t.Fatalf("IsDeepSeek = false, want true")
	}
	if got.SameModel {
		t.Fatalf("SameModel = true, want false when switching from pro to flash")
	}
	if got.ModelRef != "deepseek/deepseek-flash" {
		t.Fatalf("ModelRef = %q, want deepseek/deepseek-flash", got.ModelRef)
	}
	if got.ReasoningOff {
		t.Fatalf("ReasoningOff = true, want false")
	}
}

func TestResolveCompactionSummarizer_DeepSeekFlashReusesMainModelForCaching(t *testing.T) {
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
	cfg := &config.Config{
		Providers: []config.ProviderEntry{
			{
				Name:      "deepseek-flash",
				Kind:      "anthropic",
				BaseURL:   "https://api.deepseek.com/anthropic",
				Model:     "deepseek-flash",
				APIKeyEnv: "DEEPSEEK_API_KEY",
				Thinking:  "enabled",
				Effort:    "high",
			},
		},
	}
	mainEntry, ok := cfg.ResolveModel("deepseek-flash/deepseek-flash")
	if !ok {
		t.Fatal("failed to resolve deepseek-flash")
	}
	mainProv := &stubCompactionProvider{name: "main-flash"}

	got := resolveCompactionSummarizer(cfg, "deepseek-flash/deepseek-flash", mainEntry, mainProv, netclient.ProxySpec{})
	if got == nil {
		t.Fatal("expected non-nil summarizer config")
	}
	if !got.IsDeepSeek || !got.SameModel {
		t.Fatalf("got IsDeepSeek=%v SameModel=%v, want true/true", got.IsDeepSeek, got.SameModel)
	}
	if got.Provider != mainProv {
		t.Fatalf("expected mainProv reuse for deepseek-flash")
	}
}

func TestResolveCompactionSummarizer_DeepSeekReasoningDisabledPropagated(t *testing.T) {
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
	cfg := &config.Config{
		Providers: []config.ProviderEntry{
			{
				Name:      "deepseek",
				Kind:      "anthropic",
				BaseURL:   "https://api.deepseek.com/anthropic",
				Models:    []string{"deepseek-flash", "deepseek-v4-pro"},
				APIKeyEnv: "DEEPSEEK_API_KEY",
				Thinking:  "disabled",
			},
		},
	}
	mainEntry, _ := cfg.ResolveModel("deepseek/deepseek-v4-pro")
	mainProv := &stubCompactionProvider{name: "main-pro"}

	got := resolveCompactionSummarizer(cfg, "deepseek/deepseek-v4-pro", mainEntry, mainProv, netclient.ProxySpec{})
	if got == nil || !got.ReasoningOff {
		t.Fatalf("expected ReasoningOff=true, got %+v", got)
	}
}

func TestResolveCompactionSummarizer_ClaudeUsesHaiku55WhenAvailable(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-test")
	cfg := &config.Config{
		Providers: []config.ProviderEntry{
			{
				Name:      "anthropic",
				Kind:      "anthropic",
				BaseURL:   "https://api.anthropic.com",
				Models:    []string{"claude-sonnet-4-6", "claude-haiku-5-5"},
				APIKeyEnv: "ANTHROPIC_API_KEY",
			},
		},
	}
	mainEntry, _ := cfg.ResolveModel("anthropic/claude-sonnet-4-6")
	mainProv := &stubCompactionProvider{name: "main-sonnet"}

	got := resolveCompactionSummarizer(cfg, "anthropic/claude-sonnet-4-6", mainEntry, mainProv, netclient.ProxySpec{})
	if got == nil {
		t.Fatal("expected non-nil summarizer config")
	}
	if got.SameModel {
		t.Fatalf("SameModel = true, want false when haiku-5-5 is available")
	}
	if got.ModelRef != "anthropic/claude-haiku-5-5" {
		t.Fatalf("ModelRef = %q, want anthropic/claude-haiku-5-5", got.ModelRef)
	}
	if got.IsDeepSeek {
		t.Fatalf("IsDeepSeek = true, want false")
	}
}

func TestResolveCompactionSummarizer_ClaudeFallsBackToMainWhenNoHaiku55(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-test")
	cfg := &config.Config{
		Providers: []config.ProviderEntry{
			{
				Name:      "anthropic",
				Kind:      "anthropic",
				BaseURL:   "https://api.anthropic.com",
				Models:    []string{"claude-sonnet-4-6", "claude-haiku-4-5"},
				APIKeyEnv: "ANTHROPIC_API_KEY",
			},
		},
	}
	mainEntry, _ := cfg.ResolveModel("anthropic/claude-sonnet-4-6")
	mainProv := &stubCompactionProvider{name: "main-sonnet"}

	got := resolveCompactionSummarizer(cfg, "anthropic/claude-sonnet-4-6", mainEntry, mainProv, netclient.ProxySpec{})
	if got == nil || !got.SameModel || got.Provider != mainProv {
		t.Fatalf("expected fallback to mainProv when haiku 5.5 is absent, got %+v", got)
	}
}

func TestResolveCompactionSummarizer_OtherModelUsesMain(t *testing.T) {
	cfg := &config.Config{
		Providers: []config.ProviderEntry{
			{
				Name:  "openai",
				Kind:  "openai",
				Model: "gpt-5.6",
			},
		},
	}
	mainEntry, _ := cfg.ResolveModel("openai/gpt-5.6")
	mainProv := &stubCompactionProvider{name: "main-gpt"}

	got := resolveCompactionSummarizer(cfg, "openai/gpt-5.6", mainEntry, mainProv, netclient.ProxySpec{})
	if got == nil || !got.SameModel || got.IsDeepSeek || got.Provider != mainProv {
		t.Fatalf("expected mainProv reuse for non-DeepSeek/non-Claude, got %+v", got)
	}
}
