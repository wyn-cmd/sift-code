package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"

	"reasonix/internal/frontend/termrender"
)

func TestModeTagsFollowTheActiveTheme(t *testing.T) {
	prev := termrender.SetColorProfile(colorprofile.ANSI256)
	defer termrender.SetColorProfile(prev)
	pal := termrender.ActiveTheme()
	cases := []struct {
		name   string
		mutate func(m *model)
		bg     termrender.Color
	}{
		{"Auto", func(m *model) { m.status.ToolApprovalMode = "auto" }, pal.Warn},
		{"Plan", func(m *model) { m.status.Plan = true }, pal.Info},
		{"YOLO", func(m *model) { m.status.ToolApprovalMode = "yolo" }, pal.Danger},
	}
	for _, c := range cases {
		m := &model{}
		c.mutate(m)
		got := m.modeTag()
		want := termrender.Badge(c.bg, termrender.ReadableOn(c.bg, tagDark, tagLight), c.name)
		if got != want || !strings.Contains(got, c.name) {
			t.Errorf("%s badge = %q, want %q", c.name, got, want)
		}
	}
}
