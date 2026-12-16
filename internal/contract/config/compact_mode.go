package config

import (
	"fmt"
	"strings"
)

const (
	CompactModeFixed = "fixed"
	CompactModeAuto  = "auto"
)

// NormalizeCompactMode canonicalises the automatic maintenance mode.
func NormalizeCompactMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", CompactModeFixed:
		return CompactModeFixed, nil
	case CompactModeAuto:
		return CompactModeAuto, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrCompactModeInvalid, mode)
	}
}

// SetCompactMode selects fixed-threshold maintenance or automatic 70% early fold.
func (c *Config) SetCompactMode(mode string) error {
	normalized, err := NormalizeCompactMode(mode)
	if err != nil {
		return err
	}
	c.Agent.CompactMode = normalized
	return nil
}

// CompactModeAuto reports whether automatic early-fold estimation is enabled.
func (c *Config) CompactModeAuto() bool {
	return c != nil && strings.EqualFold(strings.TrimSpace(c.Agent.CompactMode), CompactModeAuto)
}

// ConfigFileDefinesCompactMode reports whether path explicitly sets compact_mode.
func ConfigFileDefinesCompactMode(path string) bool {
	return tomlFileDefinesKey(path, "agent", "compact_mode")
}

// SaveMinimalProjectCompactMode writes a new project config that only sets
// [agent].compact_mode.
func SaveMinimalProjectCompactMode(path, mode string) (string, error) {
	cfg := Default()
	if err := cfg.SetCompactMode(mode); err != nil {
		return "", err
	}
	body := fmt.Sprintf(`# Reasonix project configuration.
# Project-local overrides are merged over the user config.

[agent]
compact_mode = %q
`, cfg.Agent.CompactMode)
	return cfg.Agent.CompactMode, writeConfigFile(path, body)
}
