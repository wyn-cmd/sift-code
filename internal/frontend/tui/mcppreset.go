package tui

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"reasonix/internal/base/i18n"
	"reasonix/internal/base/textutil"
	"reasonix/internal/frontend/termrender"
)

// mcpPresetPicker lists the kernel's declared presets; choosing one opens the
// same review a pasted server gets, so a preset installs only by y, l or p.
type mcpPresetPicker struct {
	list []mcpDraftServer
	sel  int
}

type mcpPresetsMsg struct {
	presets []mcpDraftServer
	err     error
}

// MCPPresets lists the declared presets as reviewable drafts.
func (c *Client) MCPPresets(ctx context.Context) ([]mcpDraftServer, error) {
	var out struct {
		Presets []mcpDraftServer `json:"presets"`
	}
	err := c.do(ctx, http.MethodGet, "/mcp/presets", nil, &out)
	return out.Presets, err
}

func (m *model) openMCPPresets() tea.Cmd {
	m.mcp.busy = true
	return func() tea.Msg {
		list, err := m.client.MCPPresets(m.ctx)
		return mcpPresetsMsg{presets: list, err: err}
	}
}

func (m *model) onMCPPresets(msg mcpPresetsMsg) tea.Cmd {
	p := m.mcp
	if p == nil {
		return nil
	}
	p.busy = false
	switch {
	case msg.err != nil:
		m.tr.AddNotice("error", fmt.Sprintf(i18n.M.McpPanelErrFmt, msg.err))
		return m.commit()
	case len(msg.presets) == 0:
		m.tr.AddNotice("info", i18n.M.McpPresetNone)
		return m.commit()
	}
	p.presets = &mcpPresetPicker{list: msg.presets}
	return nil
}

// mcpPresetKey takes the keys while the preset list is open.
func (m *model) mcpPresetKey(msg tea.KeyPressMsg) (tea.Cmd, bool) {
	p := m.mcp
	pk := p.presets
	switch msg.String() {
	case "esc", "ctrl+c", "q", "left", "h":
		p.presets = nil
	case "up", "k":
		pk.sel = max(pk.sel-1, 0)
	case "down", "j":
		pk.sel = min(pk.sel+1, len(pk.list)-1)
	case "enter", "right", "l":
		chosen := pk.list[pk.sel]
		p.presets = nil
		p.review = &mcpReview{draft: mcpDraft{Servers: []mcpDraftServer{chosen}}, armedAt: time.Now().Add(mcpReviewDelay)}
	}
	return nil, true
}

func (m *model) mcpPresetLines() []string {
	pk := m.mcp.presets
	width := max(m.width-8, 12)
	lines := []string{termrender.Accent(i18n.M.McpPresetTitle)}
	for i, s := range pk.list {
		lines = append(lines, rowLine(i == pk.sel, i+1, "", clipVisible(textutil.SanitizeLaunch(s.Preset), width), true))
		lines = append(lines, wrapRows("     ", textutil.SanitizeLaunch(s.Summary), width, termrender.Dim)...)
	}
	return panel(append(lines, termrender.Dim(i18n.M.McpPresetHint)), m.width, accentEdge)
}

// presetReviewLines says what a preset adds beyond its command, and what is
// still missing before it can start.
func presetReviewLines(s mcpDraftServer, width int) []string {
	if s.Preset == "" {
		return nil
	}
	lines := wrapRows("  ", fmt.Sprintf(i18n.M.McpReviewPresetFmt, textutil.SanitizeLaunch(s.Preset)), width, termrender.Dim)
	if len(s.MissingEnv) > 0 {
		lines = append(lines, wrapRows("  ", fmt.Sprintf(i18n.M.McpPresetMissingEnvFmt, textutil.SanitizeLaunch(strings.Join(s.MissingEnv, ", "))), width, termrender.Red)...)
	}
	return lines
}

// missingEnv says some server in the draft cannot start as declared.
func (r *mcpReview) missingEnv() bool {
	for _, s := range r.draft.Servers {
		if len(s.MissingEnv) > 0 {
			return true
		}
	}
	return false
}
