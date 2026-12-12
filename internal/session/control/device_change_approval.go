package control

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"reasonix/internal/base/i18n"
	"reasonix/internal/contract/tool"
)

// DeviceChangeApprovalTool is the internal Tool name used to ask whether a
// configuration change may be committed to network devices.
const DeviceChangeApprovalTool = "device_change"

// deviceChangeApprover puts every device change to a person. No approval mode
// answers it and no answer outlives the one change it was asked about.
type deviceChangeApprover struct{ c *Controller }

func (p deviceChangeApprover) ApproveDeviceChange(ctx context.Context, req tool.DeviceChangeRequest) (bool, error) {
	names := make([]string, len(req.Devices))
	shown := make([]string, len(req.Devices))
	for i, d := range req.Devices {
		names[i] = d.Name
		shown[i] = fmt.Sprintf("%s (%s, %s)", d.Name, d.Address, d.Platform)
	}
	revert := i18n.M.DeviceChangeNoRevert
	if req.RevertIn > 0 {
		revert = fmt.Sprintf(i18n.M.DeviceChangeRevertFmt, req.RevertIn)
	}
	args, _ := json.Marshal(req)
	reply, err := p.c.requestApprovalDecision(ctx, approvalRequest{tool: DeviceChangeApprovalTool, subject: strings.Join(names, ","), args: args,
		reason: fmt.Sprintf(i18n.M.DeviceChangeReasonFmt, req.Mode, strings.Join(shown, ", "), revert, req.Diff), fresh: true})
	if err != nil {
		return false, err
	}
	return reply.allow, nil
}
