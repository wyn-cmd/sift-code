package control

import (
	"context"
	"encoding/json"
	"fmt"

	"reasonix/internal/base/i18n"
	"reasonix/internal/contract/tool"
)

// ContainerStartApprovalTool is the internal Tool name used to ask whether a tool may start a local container, with the container name as the subject.
const ContainerStartApprovalTool = "container_start"

// containerStartApprover asks the user before a tool starts a container. Starting one runs third-party code under the user's container runtime, so only a person answers, no approval mode bypasses it, and no grant outlives the one start.
type containerStartApprover struct{ c *Controller }

func (p containerStartApprover) ApproveContainerStart(ctx context.Context, req tool.ContainerStartRequest) (bool, error) {
	args, _ := json.Marshal(req)
	reply, err := p.c.requestApprovalDecision(ctx, approvalRequest{tool: ContainerStartApprovalTool, subject: req.Name, args: args,
		reason: fmt.Sprintf(i18n.M.ContainerStartReasonFmt, req.Runtime, req.Image, req.Address, req.Memory, req.Purpose), fresh: true})
	if err != nil {
		return false, err
	}
	return reply.allow, nil
}
