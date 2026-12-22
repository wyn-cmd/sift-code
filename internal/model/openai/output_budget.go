package openai

import "reasonix/internal/contract/provider"

// OutputBudget reports the default total output budget sent by this client.
func (c *client) OutputBudget() int { return c.maxOutputTokens }

// SharesContextWindow is true only for the recognized DeepSeek protocol mode.
func (c *client) SharesContextWindow() bool { return c.deepseek }

// SharedWindowInputPolicy reports that DeepSeek ignores reasoning_content from
// turns prior to the latest user message, so prompt calibration and compaction
// triggers do not over-count discarded prior-turn CoT.
func (c *client) SharedWindowInputPolicy() provider.SharedWindowInputPolicy {
	return provider.SharedWindowInputPolicy{DiscardsPriorTurnReasoning: c.deepseek}
}
