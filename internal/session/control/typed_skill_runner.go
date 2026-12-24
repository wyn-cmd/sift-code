package control

import (
	"context"

	"reasonix/internal/contract/tool"
	"reasonix/internal/ext/skill"
	"reasonix/internal/runtime/agent"
)

// typedSkillRunner is the skill runner for a skill the user typed. No parent
// tool call exists there to hand down the session's composition and consent
// paths, so they are attached here. Without them the child falls back to a
// plain session's three tools, and a scan could only be refused.
func (c *Controller) typedSkillRunner() skill.SubagentRunner {
	run := c.skillRunner
	if run == nil {
		return nil
	}
	return func(ctx context.Context, sk skill.Skill, task string, opts skill.SubagentRunOptions) (string, error) {
		ctx = agent.WithComposition(ctx, c.CompositionBinding())
		if c.asksUser {
			ctx = tool.WithActiveScanApprover(ctx, activeScanApprover{c})
			ctx = tool.WithContainerStartApprover(ctx, containerStartApprover{c})
		}
		return run(ctx, sk, task, opts)
	}
}
