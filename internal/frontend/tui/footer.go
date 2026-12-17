package tui

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"reasonix/internal/base/i18n"
	"reasonix/internal/contract/pricing"
	"reasonix/internal/frontend/termrender"
)

const footerIndent = "  "

func footerLabel(s string) string { return termrender.ThemeFg(termrender.ActiveTheme().Subtle, s) }

func footerValue(s string) string { return termrender.ThemeFg(termrender.ActiveTheme().Muted, s) }

func footerMetric(label, value string) string {
	if value == "" {
		return ""
	}
	return footerLabel(label) + " " + value
}

// statusBlock is the single-line footer under the composer: interaction state
// on the left and reasoning effort on the right.
func (m *model) statusBlock() []string {
	width := max(m.width-1, 1)
	left := m.modeTag()
	if vi := m.viModeTag(); vi != "" {
		left += " · " + vi
	}
	left += " · " + m.stateText()
	right := m.effortGroup()
	prefixW := len(footerIndent)
	if right != "" {
		if rw := termrender.VisibleWidth(right); prefixW+rw+2 <= width {
			maxLeft := width - prefixW - rw - 2
			if termrender.VisibleWidth(left) > maxLeft {
				left = termrender.Truncate(left, maxLeft, "…")
			}
			gap := width - prefixW - termrender.VisibleWidth(left) - rw
			return []string{footerIndent + left + strings.Repeat(" ", gap) + right}
		}
	}
	return []string{termrender.Truncate(footerIndent+left, width, "…")}
}

func nonEmpty(groups []string) []string {
	var out []string
	for _, g := range groups {
		if g != "" {
			out = append(out, g)
		}
	}
	return out
}

// gitText is workspace@branch followed by what differs from HEAD, as 1.x
// draws it: counts that are zero stay out.
func (m *model) gitText() string {
	g := m.git
	if !g.Repo || strings.TrimSpace(g.Name) == "" || strings.TrimSpace(g.Branch) == "" {
		return ""
	}
	t := termrender.ActiveTheme()
	branch := footerValue(g.Branch)
	if g.Detached {
		branch = termrender.Yellow(g.Branch)
	}
	out := termrender.ThemeFg(t.Warn, g.Name) + termrender.Dim("@") + branch
	var dirt []string
	if g.Added > 0 || g.Removed > 0 {
		dirt = append(dirt, termrender.Green(fmt.Sprintf("+%d", g.Added)), termrender.Red(fmt.Sprintf("-%d", g.Removed)))
	}
	if g.Untracked > 0 {
		dirt = append(dirt, termrender.Yellow(fmt.Sprintf("?%d", g.Untracked)))
	}
	if len(dirt) > 0 {
		out += "  " + strings.Join(dirt, " ")
	}
	return out
}

// statuslinePayload is the context a [statusline] command reads on stdin.
func statuslinePayload(s Status) string {
	label := s.Label
	if label == "" {
		label = modelName(s.ModelRef)
	}
	cwd := s.Cwd
	if cwd == "" {
		cwd = s.WorkspaceRoot
	}
	b, _ := json.Marshal(map[string]any{
		"model":         label,
		"contextUsed":   s.Used,
		"contextWindow": s.Window,
		"cwd":           cwd,
	})
	return string(b)
}

func (m *model) modeTag() string {
	s := m.status
	t := termrender.ActiveTheme()
	badge := func(bg termrender.Color, label string) string {
		return termrender.Badge(bg, termrender.ReadableOn(bg, tagDark, tagLight), label)
	}
	switch {
	case m.shell:
		return termrender.Badge(tagShellColor, tagLight, "Shell")
	case s.ToolApprovalMode == "yolo":
		return badge(t.Danger, "YOLO")
	case s.Plan:
		return badge(t.Info, "Plan")
	case s.ToolApprovalMode == "readOnly":
		return badge(t.Warn, "Read only")
	case s.ToolApprovalMode == "dontAsk":
		return badge(t.Warn, "Don't ask")
	case s.ToolApprovalMode == "auto":
		return badge(t.Warn, "Auto")
	}
	return badge(t.Warn, "Ask")
}

func (m *model) stateText() string {
	open := m.tr.OpenPrompt()
	tag := ""
	if m.scr != nil && m.scr.mouseOff {
		tag = " · " + termrender.Dim(i18n.M.MouseCaptureTag)
	}
	switch {
	case m.flashText() != "":
		return termrender.Green(m.flashText()) + tag
	case open != nil && open.Kind == ItemAsk:
		return footerLabel(m.viHint(i18n.M.ChatStatusQuestion, i18n.M.ChatStatusQuestionVi))
	case open != nil && open.Approval.Kind == "plan":
		return footerLabel(m.viHint(i18n.M.ChatStatusPlanApproval, i18n.M.ChatStatusPlanApprovalVi))
	case open != nil:
		return footerLabel(m.viHint(i18n.M.ChatStatusToolApproval, i18n.M.ChatStatusToolApprovalVi))
	case !m.quitArmedAt.IsZero() && time.Since(m.quitArmedAt) < quitArmWindow:
		return i18n.M.CtrlCQuitHint
	case m.shell:
		return i18n.M.ShellModeHint
	case m.tr.Running:
		return footerLabel(i18n.M.ChatStatusCycleHintCompact)
	}
	return footerValue(i18n.M.ChatStatusIdle) + " · " + footerLabel(i18n.M.ChatStatusCycleHintCompact) + tag
}

// modelLabel returns the active model name for the composer header.
func (m *model) modelLabel() string {
	if m.status.Label != "" {
		return m.status.Label
	}
	return modelName(m.status.ModelRef)
}

// effortGroup renders the right-aligned effort setting for the footer row.
func (m *model) effortGroup() string {
	switch m.status.Effort {
	case "", "auto":
		return footerMetric(i18n.M.ChatStatusEffortLabel, footerValue("auto"))
	default:
		return footerMetric(i18n.M.ChatStatusEffortLabel, termrender.ThemeFg(termrender.ActiveTheme().Info, termrender.Bold(m.status.Effort)))
	}
}

func (m *model) telemetry() []string {
	s := m.status
	var out []string
	if body, rate, ok := cacheStatus(s); ok {
		out = append(out, footerMetric(i18n.M.ChatStatusCacheLabel, termrender.ThemeFg(cacheColor(rate), body)))
	}
	out = append(out, contextGroups(s.Used, s.Window, m.compaction)...)
	if m.balance != "" {
		out = append(out, footerMetric(i18n.M.ChatStatusBalanceLabel, footerValue(m.balance)))
	}
	if cost := quoteText(s.SessionCostQuote); cost != "" {
		out = append(out, footerMetric(i18n.M.ChatStatusCostLabel, footerValue(cost)))
	}
	if goal := goalGroup(s); goal != "" {
		out = append(out, goal)
	}
	return out
}

// goalGroup is a goal's state and what it has used, drawn while there is a goal.
// A goal that is not running also names why, by the kernel's own code.
func goalGroup(s Status) string {
	if s.Goal == "" || s.GoalRuntime == nil {
		return ""
	}
	r := s.GoalRuntime
	state := map[string]string{
		"running": i18n.M.ChatStatusGoalRunning, "complete": i18n.M.ChatStatusGoalComplete,
		"blocked": i18n.M.ChatStatusGoalBlocked, "stopped": i18n.M.ChatStatusGoalStopped,
	}[s.GoalStatus]
	if state == "" {
		state = s.GoalStatus
	}
	body := fmt.Sprintf(i18n.M.ChatStatusGoalFmt, state, r.TurnsUsed, shortTokens(r.TokensUsed), i18n.Elapsed(time.Duration(r.WorkDurationMs)*time.Millisecond))
	if r.StopCause != "" && s.GoalStatus != "running" {
		body += " · " + r.StopCause
	}
	return footerMetric(i18n.M.ChatStatusGoalLabel, footerValue(body))
}

func cacheStatus(s Status) (string, float64, bool) {
	var parts []string
	rate := 0.0
	if u := s.LastUsage; u != nil && u.CacheHitTokens+u.CacheMissTokens > 0 {
		rate = pct(u.CacheHitTokens, u.CacheHitTokens+u.CacheMissTokens)
		parts = append(parts, fmt.Sprintf(i18n.M.ChatStatusCacheNowFmt, fmt.Sprintf("%.2f%%", rate)))
	}
	if total := s.CacheHit + s.CacheMiss; total > 0 {
		rate = pct(s.CacheHit, total)
		parts = append(parts, fmt.Sprintf(i18n.M.ChatStatusCacheAvgFmt, fmt.Sprintf("%.2f%%", rate)))
	}
	return strings.Join(parts, " · "), rate, len(parts) > 0
}

func pct(n, of int) float64 { return float64(n) * 100 / float64(of) }

func cacheColor(rate float64) termrender.Color {
	t := termrender.ActiveTheme()
	switch {
	case rate >= 80:
		return t.Success
	case rate >= 50:
		return t.Info
	}
	return t.Warn
}

// contextGroups shows how full the window is and, where the session folds
// before the window ends, how much room is left before it does.
func contextGroups(used, window int, c Compaction) []string {
	if used == 0 || window == 0 {
		return nil
	}
	t := termrender.ActiveTheme()
	p := used * 100 / window
	threshold := 0
	switch {
	case c.Trigger > 0:
		threshold = c.Trigger * 100 / window
	case c.Ratio > 0 && c.Ratio < 1:
		threshold = int(c.Ratio * 100)
	}
	if threshold <= 0 || threshold >= 100 {
		color := t.Muted
		switch {
		case p >= 85:
			color = t.Danger
		case p >= 60:
			color = t.Warn
		}
		return []string{footerMetric(i18n.M.ChatStatusContextLabel, termrender.ThemeFg(color, fmt.Sprintf("%s / %s (%d%%)", shortTokens(used), shortTokens(window), p)))}
	}
	left := max(threshold-p, 0)
	ctxColor, foldColor := t.Muted, t.Muted
	switch {
	case p >= threshold:
		ctxColor, foldColor = t.Warn, t.Danger
	case left <= 10:
		ctxColor, foldColor = t.Warn, t.Warn
	}
	return []string{
		footerMetric(i18n.M.ChatStatusContextLabel, termrender.ThemeFg(ctxColor, fmt.Sprintf("%s (%d%%)", shortTokens(used), p))),
		footerMetric(i18n.M.ChatStatusCompactLabel, termrender.ThemeFg(foldColor, fmt.Sprintf("%d%%", left))),
	}
}

// quoteText is the session's spend, or "" where the kernel could not price
// it: an estimate never shows as a bare zero.
func quoteText(q *CostQuote) string {
	if q == nil || !q.CostComplete {
		return ""
	}
	money := q.Original
	if q.Selected != nil {
		money = *q.Selected
	}
	amount, err := strconv.ParseFloat(money.Amount, 64)
	if err != nil || amount <= 0 {
		return ""
	}
	text := fmt.Sprintf("≈%s%.4f", pricing.CurrencySymbol(money.Currency), amount)
	if band := rateBandText(q.RateBand); band != "" {
		text += " · " + band
	}
	return text
}

// rateBandText names the side of the vendor's peak window the spend was billed
// on; "" for a total the kernel could not place on one.
func rateBandText(band string) string {
	switch band {
	case pricing.RateBandPeak:
		return i18n.M.RateBandPeak
	case pricing.RateBandOffPeak:
		return i18n.M.RateBandOffPeak
	case pricing.RateBandMixed:
		return i18n.M.RateBandMixed
	}
	return ""
}
