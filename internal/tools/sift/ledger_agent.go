package sift

import (
	"context"
	"strconv"

	"reasonix/internal/contract/tool"
)

// Agent labels on a ledger entry. An entry with no label was written by a caller that could not say
// (an entry from before the label existed, or a call made outside an agent's tool loop).
const (
	ledgerAgentRoot     = "root"
	ledgerAgentSubagent = "subagent:"
)

// callerLabel names the agent a call runs for: "root", or "subagent:<depth>" for a sub-agent.
func applyAutomatedIdentity(ctx context.Context, e *LedgerEntry) {
	if a, ok := tool.AutomatedCallFrom(ctx); ok {
		e.RunID, e.AckName, e.Model, e.Effort = a.RunID, a.AckName, a.Model, a.Effort
	}
}

func callerLabel(ctx context.Context) string {
	c, ok := tool.CallerFrom(ctx)
	switch {
	case !ok:
		return ""
	case c.Depth == 0:
		return ledgerAgentRoot
	default:
		return ledgerAgentSubagent + strconv.Itoa(c.Depth)
	}
}
