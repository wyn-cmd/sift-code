package boot

import (
	"strings"

	"reasonix/internal/contract/config"
	"reasonix/internal/model/openai"
)

// escalatedEffort is the depth a turn in trouble is raised to, or "" for never.
// Opt-in: no gain was measured. It covers official DeepSeek at a default low
// effort; a level the user stored or passed is left alone.
func escalatedEffort(cfg *config.Config, entry *config.ProviderEntry) string {
	if !cfg.Agent.AdaptiveEffort || entry == nil || strings.TrimSpace(entry.Effort) != "" {
		return ""
	}
	if !openai.IsDeepSeek(entry.BaseURL) || config.EffectiveEffort(entry) != "low" {
		return ""
	}
	return "max"
}
