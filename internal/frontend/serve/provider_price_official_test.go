package serve

import (
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/provider"
)

func entryWithCard(baseURL string, card *provider.Pricing) *config.ProviderEntry {
	return &config.ProviderEntry{
		Name: "deepseek", Kind: "openai", BaseURL: baseURL,
		Models: []string{"deepseek-flash"}, Prices: map[string]*provider.Pricing{"deepseek-flash": card},
	}
}
