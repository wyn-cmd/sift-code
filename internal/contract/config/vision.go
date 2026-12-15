package config

import (
	"net/url"
	"reasonix/internal/contract/provider"
	"slices"
	"strings"
)

var mimoVisionModels = map[string]bool{
	"mimo-v2.5":    true,
	"mimo-v2-omni": true,
}

// CanConfigureVision reports whether user-supplied vision metadata may enable
// image input for this endpoint. DeepSeek's official APIs stay authoritative
// over persisted provider-wide flags, vision_models, and model overrides — but
// the host serves image-taking models now, so the answer is per model rather
// than per endpoint. Custom DeepSeek-compatible gateways remain configurable
// because they may implement their own multimodal translation layer.
func CanConfigureVision(e *ProviderEntry) bool {
	if e == nil {
		return false
	}
	if !provider.IsDeepSeekEndpoint(e.BaseURL) {
		return true
	}
	return provider.DeepSeekTakesImages(e.Model)
}

// EffectiveVision resolves whether the selected model accepts image input.
// Explicit provider vision still wins for custom vision-capable gateways; the
// MiMo endpoint heuristic is deliberately limited to known MiMo endpoints so
// arbitrary OpenAI-compatible proxies do not get image payloads unexpectedly.
func EffectiveVision(e *ProviderEntry) bool {
	if !CanConfigureVision(e) {
		return false
	}
	if enabled, explicit := explicitModelVision(e); explicit {
		return enabled
	}
	if e.Vision {
		return true
	}
	return isOfficialMimoVisionEntry(e)
}

// VisionDeclared reports whether anything answers the image question for this
// entry at all, as opposed to nobody having said. EffectiveVision folds "no"
// and "unlabelled" into one false — the right default for deciding whether to
// send pixels, and the wrong thing to tell a user, because a relay's model is
// not text-only, it is undeclared.
func VisionDeclared(e *ProviderEntry) bool {
	// The kernel's own refusal is an answer, and it is a no.
	if !CanConfigureVision(e) {
		return true
	}
	if _, explicit := explicitModelVision(e); explicit {
		return true
	}
	return e.Vision || isOfficialMimoVisionEntry(e)
}

func explicitModelVision(e *ProviderEntry) (enabled, explicit bool) {
	if e == nil {
		return false, false
	}
	if e.visionOverride != nil {
		return *e.visionOverride, true
	}
	if e.HasVisionModel(e.Model) {
		return true, true
	}
	return false, false
}

func (e *ProviderEntry) HasVisionModel(model string) bool {
	model = strings.TrimSpace(model)
	if model == "" {
		return false
	}
	for _, candidate := range e.VisionModels {
		if strings.EqualFold(strings.TrimSpace(candidate), model) {
			return true
		}
	}
	return false
}

func isOfficialMimoVisionEntry(e *ProviderEntry) bool {
	if !isOpenAIProviderKind(e) || !mimoVisionModels[strings.ToLower(strings.TrimSpace(e.Model))] {
		return false
	}
	switch officialMimoHost(e.BaseURL) {
	case "api.xiaomimimo.com", "token-plan-cn.xiaomimimo.com":
		return true
	default:
		return false
	}
}

func officialMimoHost(baseURL string) string {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func IsLikelyVisionModel(model string) bool {
	model = strings.TrimSpace(model)
	if model == "" {
		return false
	}
	lower := strings.ToLower(model)
	if mimoVisionModels[lower] {
		return true
	}
	tokens := strings.FieldsFunc(lower, modelTokenSeparator)
	if slices.Contains(tokens, "audio") {
		return false
	}
	if strings.HasPrefix(lower, "gpt-4o") {
		return true
	}
	for _, token := range tokens {
		switch token {
		case "vl", "vision", "visual", "multimodal", "omni":
			return true
		}
	}
	return false
}

func modelTokenSeparator(r rune) bool {
	return r == '-' || r == '_' || r == '.' || r == '/' || r == ':'
}
