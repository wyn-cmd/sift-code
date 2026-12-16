package control

import "reasonix/internal/contract/config"

// syncCompactAdaptive enables early-fold estimation when configured, or for
// the executor under permission-mode auto. Other permission modes need the setting.
func (c *Controller) syncCompactAdaptive() {
	if c == nil || c.executor == nil {
		return
	}
	adapt := c.compactMode == config.CompactModeAuto || normalizeToolApprovalMode(c.ToolApprovalMode()) == ToolApprovalAuto
	c.executor.SetCompactAdaptive(adapt)
}
