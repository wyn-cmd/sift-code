package anthropic

import (
	"slices"
	"strings"

	"reasonix/internal/contract/provider"
)

// requestDepths is what a request may change about the built effort.
type requestDepths struct {
	efforts    []string
	autoBudget bool // the default max_tokens came from the effort, not from config
}

// RequestEfforts lists the depths a request's EffortOverride may take. Only the
// DeepSeek contract reads an override, and one cannot switch thinking back on.
func (c *client) RequestEfforts() []string {
	if !c.deepSeekThinkingEnabled() {
		return nil
	}
	return slices.Clone(c.perRequest.efforts)
}

// deepSeekRequestEfforts is the depth ladder of model, narrowed to the levels the
// entry declares when it declares any.
func deepSeekRequestEfforts(model string, declared []string) []string {
	levels := []string{"low", "high", "max"}
	if deepSeekAnthropicUsesProEffortMapping(model) {
		levels = levels[1:]
	}
	if len(declared) == 0 {
		return levels
	}
	return slices.DeleteFunc(levels, func(level string) bool {
		return !slices.ContainsFunc(declared, func(d string) bool { return strings.EqualFold(strings.TrimSpace(d), level) })
	})
}

// requestOutputBudget is max_tokens for a request that names none. A request
// deeper than the built effort gets that depth's automatic budget.
func (c *client) requestOutputBudget(req provider.Request) int {
	budget := c.defaultMaxTokens
	if budget <= 0 {
		return defaultMaxTokens
	}
	if c.perRequest.autoBudget && req.EffortOverride != "" && c.deepSeekThinkingEnabled() {
		return max(budget, provider.AutoOutputBudget(true, req.EffortOverride))
	}
	return budget
}
