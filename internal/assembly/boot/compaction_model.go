package boot

import (
	"log/slog"
	"strings"

	"reasonix/internal/base/netclient"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/provider"
	"reasonix/internal/runtime/agent"
)

// resolveCompactionSummarizer chooses the model that writes the natural-language
// handoff summary alongside a compaction archive:
//   - DeepSeek sessions prefer deepseek-flash when available (else main model),
//     carrying whether the user disabled DeepSeek reasoning.
//   - Claude sessions prefer Haiku 5.5 when available (else main model).
//   - All other sessions use the session's main model.
func resolveCompactionSummarizer(
	cfg *config.Config,
	mainRef string,
	mainEntry *config.ProviderEntry,
	mainProv provider.Provider,
	proxySpec netclient.ProxySpec,
) *agent.CompactSummarizerConfig {
	if mainProv == nil {
		return nil
	}
	var mainPrice *provider.Pricing
	if mainEntry != nil {
		mainPrice = mainEntry.Price
	}
	isDeepSeek := isDeepSeekCompactionEntry(mainEntry)
	reasoningOff := isReasoningDisabledEntry(mainEntry)
	fallback := &agent.CompactSummarizerConfig{
		Provider:     mainProv,
		ModelRef:     mainRef,
		Pricing:      mainPrice,
		SameModel:    true,
		IsDeepSeek:   isDeepSeek,
		ReasoningOff: reasoningOff,
	}
	if cfg == nil || mainEntry == nil {
		return fallback
	}

	switch {
	case isDeepSeek:
		if isDeepSeekFlashModel(mainEntry.Model) {
			return fallback
		}
		targetRef, targetEntry, ok := findDeepSeekFlashEntry(cfg, mainEntry)
		if !ok {
			return fallback
		}
		if reasoningOff {
			cp := *targetEntry
			cp.Thinking = "disabled"
			cp.Effort = "disabled"
			targetEntry = &cp
		}
		prov, err := NewProviderWithProxy(targetEntry, proxySpec)
		if err != nil {
			slog.Warn("compaction summarizer construction failed, falling back to session main model", "model", targetRef, "err", err)
			return fallback
		}
		return &agent.CompactSummarizerConfig{
			Provider:     prov,
			ModelRef:     targetRef,
			Pricing:      targetEntry.Price,
			SameModel:    false,
			IsDeepSeek:   true,
			ReasoningOff: reasoningOff,
		}

	case isClaudeCompactionEntry(mainEntry):
		if isHaikuModel(mainEntry.Model) {
			return fallback
		}
		targetRef, targetEntry, ok := findClaudeHaiku55Entry(cfg, mainEntry)
		if !ok {
			return fallback
		}
		prov, err := NewProviderWithProxy(targetEntry, proxySpec)
		if err != nil {
			slog.Warn("compaction summarizer construction failed, falling back to session main model", "model", targetRef, "err", err)
			return fallback
		}
		return &agent.CompactSummarizerConfig{
			Provider:  prov,
			ModelRef:  targetRef,
			Pricing:   targetEntry.Price,
			SameModel: false,
		}
	}
	return fallback
}

func isDeepSeekCompactionEntry(e *config.ProviderEntry) bool {
	if e == nil {
		return false
	}
	model := strings.ToLower(strings.TrimSpace(e.Model))
	baseURL := strings.ToLower(strings.TrimSpace(e.BaseURL))
	return strings.Contains(model, "deepseek") ||
		strings.Contains(baseURL, "deepseek.com") ||
		strings.EqualFold(strings.TrimSpace(e.ReasoningProtocol), config.ReasoningProtocolDeepSeek)
}

func isDeepSeekFlashModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == config.DeepSeekFlashModel || strings.HasSuffix(m, "/"+config.DeepSeekFlashModel) {
		return true
	}
	return strings.Contains(m, "deepseek") && strings.Contains(m, "flash")
}

func isClaudeCompactionEntry(e *config.ProviderEntry) bool {
	return e != nil && strings.Contains(strings.ToLower(strings.TrimSpace(e.Model)), "claude")
}

func isHaikuModel(model string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(model)), "haiku")
}

func isHaiku55Model(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	return strings.Contains(m, "haiku") && (strings.Contains(m, "5-5") || strings.Contains(m, "5.5"))
}

func isReasoningDisabledEntry(e *config.ProviderEntry) bool {
	if e == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(e.Thinking), "disabled") {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(e.Effort)) {
	case "disabled", "off", "none":
		return true
	}
	return false
}

func findDeepSeekFlashEntry(cfg *config.Config, mainEntry *config.ProviderEntry) (string, *config.ProviderEntry, bool) {
	// Prefer a flash model on the exact same provider entry first.
	if ref, entry, ok := resolveMatchingModelOnProvider(cfg, mainEntry.Name, isDeepSeekFlashModel); ok {
		return ref, entry, true
	}
	// Otherwise search other configured DeepSeek providers that can authenticate.
	for i := range cfg.Providers {
		p := &cfg.Providers[i]
		if p.Name == mainEntry.Name || p.Kind == config.UnconfiguredKind {
			continue
		}
		if !providerEntryUsable(p, mainEntry) {
			continue
		}
		if ref, entry, ok := resolveMatchingModelOnProvider(cfg, p.Name, isDeepSeekFlashModel); ok {
			return ref, entry, true
		}
	}
	return "", nil, false
}

func findClaudeHaiku55Entry(cfg *config.Config, mainEntry *config.ProviderEntry) (string, *config.ProviderEntry, bool) {
	if ref, entry, ok := resolveMatchingModelOnProvider(cfg, mainEntry.Name, isHaiku55Model); ok {
		return ref, entry, true
	}
	for i := range cfg.Providers {
		p := &cfg.Providers[i]
		if p.Name == mainEntry.Name || p.Kind == config.UnconfiguredKind {
			continue
		}
		if p.Kind != mainEntry.Kind || !providerEntryUsable(p, mainEntry) {
			continue
		}
		if ref, entry, ok := resolveMatchingModelOnProvider(cfg, p.Name, isHaiku55Model); ok {
			return ref, entry, true
		}
	}
	return "", nil, false
}

func resolveMatchingModelOnProvider(cfg *config.Config, providerName string, match func(string) bool) (string, *config.ProviderEntry, bool) {
	if cfg == nil || strings.TrimSpace(providerName) == "" {
		return "", nil, false
	}
	for _, p := range cfg.Providers {
		if p.Name != providerName {
			continue
		}
		for _, m := range p.ModelList() {
			if !match(m) {
				continue
			}
			ref := p.Name + "/" + m
			if entry, ok := cfg.ResolveModel(ref); ok {
				return ref, entry, true
			}
		}
	}
	return "", nil, false
}

func providerEntryUsable(candidate, mainEntry *config.ProviderEntry) bool {
	if candidate == nil {
		return false
	}
	if !candidate.RequiresAPIKey() {
		return true
	}
	if candidate.APIKey() != "" {
		return true
	}
	return mainEntry != nil && candidate.APIKeyEnv != "" && candidate.APIKeyEnv == mainEntry.APIKeyEnv
}
