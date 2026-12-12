package control

import (
	"strings"
	"testing"

	"reasonix/internal/base/i18n"
)

// A frontend that routes raw input through Submit gets /preset, its aliases
// and /remote answered, not "unknown command".
func TestPresetIsAnsweredOnSubmitPath(t *testing.T) {
	c, take := settingsController(t)
	for _, line := range []string{"/preset", "/work-mode", "/profile"} {
		c.Submit(line)
		got := take()
		if len(got) == 0 || strings.Contains(strings.Join(got, "\n"), "unknown command") {
			t.Errorf("%s was not answered: %q", line, got)
		}
	}
}

func TestPresetSetsTheRoleForTheSession(t *testing.T) {
	c, take := settingsController(t)
	c.Submit("/preset delivery")
	if got := c.AgentPreset(); got != "delivery" {
		t.Fatalf("preset after /preset delivery = %q", got)
	}
	if n := lastNotice(t, take()); !strings.Contains(n, "delivery") {
		t.Fatalf("notice = %q", n)
	}
	c.Submit("/preset nonsense")
	if got := c.AgentPreset(); got != "delivery" {
		t.Fatalf("an unknown value changed the preset to %q", got)
	}
	if n := lastNotice(t, take()); n != i18n.M.WorkModeUsage {
		t.Fatalf("notice = %q, want usage", n)
	}
}

func TestPresetAliasWarnsItIsDeprecated(t *testing.T) {
	c, take := settingsController(t)
	c.Submit("/work-mode balanced")
	got := take()
	if len(got) != 2 || got[0] != i18n.M.WorkModeDeprecatedNotice {
		t.Fatalf("notices = %q", got)
	}
}
