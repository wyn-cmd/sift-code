package boot

import (
	"strings"
	"testing"
)

// The github skill costs a turn one listing line: neither the line nor the
// playbook may reach the cache-stable prefix, and the body waits to be invoked.
func TestEffectGitHubSkillStaysOutOfThePrefix(t *testing.T) {
	req := catalogRun(t, "boot-effect-github-skill", "alphaskill", "does the alpha thing")
	const line, body = "- github — ", "Send the reads a task needs"
	if sys := systemOf(req); strings.Contains(sys, line) || strings.Contains(sys, body) {
		t.Fatal("the github skill reached the system prompt")
	}
	turn := userMessages(req)
	if strings.Count(turn, line) != 1 {
		t.Fatalf("the turn does not list the github skill once:\n%s", turn)
	}
	if strings.Contains(turn, body) {
		t.Fatal("the playbook was sent before anyone asked for it")
	}
}
