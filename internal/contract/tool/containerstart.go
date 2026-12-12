package tool

import "context"

// ContainerStartRequest is a tool about to start a local container on the user's container runtime. Every field is shown to the user before anything runs.
type ContainerStartRequest struct {
	Runtime string
	Image   string
	Name    string
	// Address is the only host address the container publishes on.
	Address string
	Memory  string
	Purpose string
}

// ContainerStartApprover asks a person whether one container may start. It is a fresh human decision where no approval mode answers it, and a nil approver (headless runs or sub-agents with no interactive parent) fails closed.
type ContainerStartApprover interface {
	ApproveContainerStart(ctx context.Context, req ContainerStartRequest) (allow bool, err error)
}

type containerStartApproverContextKey struct{}

// WithContainerStartApprover stamps an interactive approver onto a tool execution context.
func WithContainerStartApprover(ctx context.Context, approver ContainerStartApprover) context.Context {
	if approver == nil {
		return ctx
	}
	return context.WithValue(ctx, containerStartApproverContextKey{}, approver)
}

// ContainerStartApproverFrom returns the approver carried by ctx.
func ContainerStartApproverFrom(ctx context.Context) (ContainerStartApprover, bool) {
	if ctx == nil {
		return nil, false
	}
	approver, ok := ctx.Value(containerStartApproverContextKey{}).(ContainerStartApprover)
	return approver, ok && approver != nil
}
