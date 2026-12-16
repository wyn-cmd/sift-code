package agent

import (
	"sync"

	"reasonix/internal/contract/provider"
)

const (
	adaptiveEarlyRatio      = 0.70
	adaptiveHorizonRounds   = 2
	compactAutoNoticeText   = "Auto compaction: this session is estimated to pass the configured threshold, so it folds at 70% instead of 90%. The fixed system/tool prefix stays cached; long sessions past 900K tokens (or repeated folds) benefit most. 90% is the default for context quality, 70% is a compromise, and 50% is recommended for saving if earlier context loss is acceptable."
	compactAutoNoticeDetail = "auto_ratio=0.70 early_ratio=0.70 base_ratio=0.90"
)

// adaptiveCompact holds the session-local estimator that decides whether an
// auto-compaction session should fold at 70% before the fixed threshold.
type adaptiveCompact struct {
	mu         sync.Mutex
	enabled    bool
	observed   bool
	lastTokens int
	growth     int
	early      bool
	announced  bool
}

func (s *adaptiveCompact) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observed = false
	s.lastTokens = 0
	s.growth = 0
	s.early = false
	s.announced = false
}

func (s *adaptiveCompact) setEnabled(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = on
	if !on {
		s.early = false
	}
}

func (s *adaptiveCompact) isEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}

func (s *adaptiveCompact) earlyActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled && s.early
}

func (a *contextWindow) effectiveCompactRatio() float64 {
	ratio := a.compactRatio
	if ratio <= 0 {
		ratio = defaultCompactRatio
	}
	if a.sess.win.adaptive.earlyActive() && ratio > adaptiveEarlyRatio {
		return adaptiveEarlyRatio
	}
	return ratio
}

func (a *contextWindow) setCompactAdaptive(on bool) {
	a.sess.win.adaptive.setEnabled(on)
}

func (a *contextWindow) compactAdaptiveEnabled() bool {
	return a.sess.win.adaptive.isEnabled()
}

// observeAdaptiveCompact updates the growth estimate from the visible request
// and decides whether an auto-mode session should fold at 70%. It uses host
// state only; no estimator prompt is sent.
func (a *contextWindow) observeAdaptiveCompact(visible []provider.Message, est int) (announce bool) {
	window := a.effectiveContextWindow()
	base := a.compactRatio
	if base <= 0 {
		base = defaultCompactRatio
	}
	midTurn, userTurns := adaptiveTurnShape(a, visible)
	folded := a.currentProjectionVersion() > 0

	s := &a.sess.win.adaptive
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled {
		s.early = false
		return false
	}
	if !s.observed {
		s.observed = true
		s.lastTokens = est
		s.growth = 0
	} else {
		switch {
		case est > s.lastTokens:
			s.growth = est - s.lastTokens
		case est < s.lastTokens:
			s.growth = 0
		}
		s.lastTokens = est
	}
	if window <= 0 || base <= adaptiveEarlyRatio {
		s.early = false
		return false
	}
	atEarly := est >= int(float64(window)*adaptiveEarlyRatio)
	belowBase := est < int(float64(window)*base)
	crossingSoon := s.growth > 0 && est+s.growth*adaptiveHorizonRounds >= int(float64(window)*base)
	early := atEarly && belowBase && (folded || midTurn || userTurns >= 2 || crossingSoon)
	s.early = early
	if early && !s.announced {
		s.announced = true
		return true
	}
	return false
}

func adaptiveTurnShape(a *contextWindow, visible []provider.Message) (midTurn bool, userTurns int) {
	active := a.activeTurnStart(visible)
	for i, m := range visible {
		if m.Role == provider.RoleUser && !m.LocalOnly && !isCompactionSummary(m) {
			userTurns++
		}
		if active >= 0 && i > active {
			if m.Role == provider.RoleTool || (m.Role == provider.RoleAssistant && len(m.ToolCalls) > 0) {
				midTurn = true
			}
		}
	}
	return midTurn, userTurns
}

// CompactRatio returns the effective fraction of the window at which
// auto-compaction fires (e.g. 0.8, or 0.7 while auto mode folds early).
func (a *Agent) CompactRatio() float64 { return a.window().effectiveCompactRatio() }

// SetCompactAdaptive enables or disables the auto-mode early-fold estimator.
func (a *Agent) SetCompactAdaptive(on bool) {
	if a != nil {
		a.window().setCompactAdaptive(on)
	}
}

// CompactAdaptive reports whether auto-mode early-fold estimation is enabled.
func (a *Agent) CompactAdaptive() bool {
	return a != nil && a.window().compactAdaptiveEnabled()
}
