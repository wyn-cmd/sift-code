package control

import (
	"encoding/json"

	"reasonix/internal/contract/tool"
)

// approvalScope is what approving a call to name authorizes beyond the call,
// as the tool declares it; see tool.ApprovalScoper.
func (c *Controller) approvalScope(name string) string {
	reg := c.mcp.registry()
	if reg == nil {
		return ""
	}
	t, ok := reg.Get(name)
	if !ok {
		return ""
	}
	return tool.ApprovalScopeOf(t)
}

// approvalPreview returns the tool's own structured facts for the call, when
// the tool can describe what approving it would do.
func (c *Controller) approvalPreview(name string, args json.RawMessage) json.RawMessage {
	reg := c.mcp.registry()
	if reg == nil {
		return nil
	}
	t, ok := reg.Get(name)
	if !ok {
		return nil
	}
	preview := tool.ApprovalPreviewOf(t, args)
	if preview == nil {
		return nil
	}
	raw, err := json.Marshal(preview)
	if err != nil || len(raw) == 0 || string(raw) == "{}" {
		return nil
	}
	return raw
}
