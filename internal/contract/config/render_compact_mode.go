package config

import (
	"fmt"
	"strings"
)

func writeCompactRatioLines(b *strings.Builder, agent AgentConfig) {
	fmt.Fprintf(b, "compact_ratio       = %s   # 0.90 legacy default; 0.70 balanced; 0.50 recommended for saving\n", formatFloat(agent.CompactRatio))
	if agent.CompactMode != "" && agent.CompactMode != CompactModeFixed {
		fmt.Fprintf(b, "compact_mode        = %q   # estimated early fold at 70%% for long sessions; 90%% legacy default / 70%% balanced / 50%% saving\n", agent.CompactMode)
		return
	}
	b.WriteString("# compact_mode        = \"auto\"   # estimated early fold at 70% for long sessions; 50% saves more if losing earlier context is acceptable\n")
}
