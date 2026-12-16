package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestCompactModeValidationAndCanonicalisation(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", CompactModeFixed},
		{"fixed", CompactModeFixed},
		{"AUTO", CompactModeAuto},
		{" auto ", CompactModeAuto},
	} {
		cfg := Default()
		if err := cfg.SetCompactMode(c.in); err != nil || cfg.Agent.CompactMode != c.want {
			t.Fatalf("SetCompactMode(%q) = %q, %v; want %q", c.in, cfg.Agent.CompactMode, err, c.want)
		}
	}
	cfg := Default()
	if err := cfg.SetCompactMode("sometimes"); !errors.Is(err, ErrCompactModeInvalid) || cfg.Agent.CompactMode != CompactModeFixed {
		t.Fatalf("invalid mode err=%v value=%q", err, cfg.Agent.CompactMode)
	}
}

func TestCompactModeRendersAndReloads(t *testing.T) {
	cfg := Default()
	if err := cfg.SetCompactMode(CompactModeAuto); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(testenv.TempDir(t), "config.toml")
	if err := cfg.SaveTo(path); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `compact_mode        = "auto"`) {
		t.Fatalf("rendered config missing compact_mode:\n%s", body)
	}
	loaded, err := LoadForRootReadOnly(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	_ = loaded
	raw, err := LoadForEditReadOnlyStrict(path)
	if err != nil {
		t.Fatal(err)
	}
	if !raw.CompactModeAuto() || raw.Agent.CompactMode != CompactModeAuto {
		t.Fatalf("reloaded compact_mode = %q", raw.Agent.CompactMode)
	}
}
