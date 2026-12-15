package serve

import (
	"testing"

	"reasonix/internal/contract/config"
)

func mustEntry(t *testing.T, name string) *config.ProviderEntry {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	for i := range cfg.Providers {
		if cfg.Providers[i].Name == name {
			return &cfg.Providers[i]
		}
	}
	t.Fatalf("no provider %s", name)
	return nil
}
