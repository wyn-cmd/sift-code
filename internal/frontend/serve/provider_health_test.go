package serve

import (
	"os"
	"testing"

	"reasonix/internal/contract/config"
)

func TestHealthSettingsRoundTripAndMalformedConfig(t *testing.T) {
	s := newProviderEditServer(t)
	s.AllowProviderEdit()
	if err := s.ctl().SaveProviderHealthSettings(true); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadForEditReadOnlyStrict(config.UserConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Desktop.Theme = "light"
	if err = cfg.SaveTo(config.UserConfigPath()); err != nil {
		t.Fatal(err)
	}
	got, err := s.ctl().ProviderHealthSettings()
	if err != nil || !got.Enabled {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if err = os.WriteFile(config.UserConfigPath(), []byte("[broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.ctl().SaveProviderHealthSettings(false); err == nil {
		t.Fatal("overwrote broken config")
	}
	if _, err = s.ctl().ProviderHealth(t.Context(), "existing"); err == nil {
		t.Fatal("used stale consent after unreadable config")
	}
}
