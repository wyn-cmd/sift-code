package anthropic

import "reasonix/internal/contract/provider"

// OutputBudget reports the mandatory max_tokens default used by this client.
func (c *client) OutputBudget() int { return c.defaultMaxTokens }

// SharesContextWindow is true only for the official DeepSeek endpoint mode.
func (c *client) SharesContextWindow() bool { return c.deepseek }

// SharedWindowInputPolicy reports that DeepSeek ignores thinking blocks from
// turns prior to the latest user message, so prompt calibration and compaction
// triggers do not over-count discarded prior-turn CoT.
func (c *client) SharedWindowInputPolicy() provider.SharedWindowInputPolicy {
	return provider.SharedWindowInputPolicy{DiscardsPriorTurnReasoning: c.deepseek}
}
