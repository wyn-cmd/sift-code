package tui

import (
	"fmt"
	"strings"
	"time"

	"reasonix/internal/base/i18n"
	"reasonix/internal/frontend/termrender"
)

// formatTimingStats renders /stats from the kernel's local timing snapshot.
func formatTimingStats(s TimingStats) string {
	lines := []string{termrender.Accent("Timing stats"), "  local only · never sent to the model"}
	if s.Turns == 0 && s.TotalMs == 0 {
		return strings.Join(append(lines, "  no completed turns yet"), "\n")
	}
	share := func(ms int64) string {
		if s.TotalMs <= 0 {
			return ""
		}
		return fmt.Sprintf(" · %.0f%%", float64(ms)*100/float64(s.TotalMs))
	}
	avg := func(ms int64, n int) string {
		if n <= 0 {
			return ""
		}
		return fmt.Sprintf(" · avg %s", elapsedMs(ms/int64(n)))
	}
	lines = append(lines,
		fmt.Sprintf("  turns        %d", s.Turns),
		fmt.Sprintf("  total        %s", elapsedMs(s.TotalMs)),
		fmt.Sprintf("  model wait   %s%s%s", elapsedMs(s.ModelWaitMs), share(s.ModelWaitMs), avg(s.ModelWaitMs, s.Requests)),
		fmt.Sprintf("  model reply  %s%s%s", elapsedMs(s.ModelReplyMs), share(s.ModelReplyMs), avg(s.ModelReplyMs, s.Requests)),
		fmt.Sprintf("  tool run     %s%s · %d calls", elapsedMs(s.ToolRunMs), share(s.ToolRunMs), s.ToolCalls),
		fmt.Sprintf("  other        %s%s", elapsedMs(s.OtherMs), share(s.OtherMs)),
		fmt.Sprintf("  requests     %d (retries %d)", s.Requests, s.Retries),
	)
	return strings.Join(lines, "\n")
}

func elapsedMs(ms int64) string {
	if ms <= 0 {
		return "0ms"
	}
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return i18n.Elapsed(time.Duration(ms) * time.Millisecond)
}
