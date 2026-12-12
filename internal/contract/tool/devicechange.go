package tool

import "context"

// DeviceTarget is one network device a change would be applied to.
type DeviceTarget struct {
	Name     string
	Address  string
	Platform string
}

// DeviceChangeRequest is a configuration change about to be committed. Diff is
// what the devices themselves computed against the candidate, not model text.
type DeviceChangeRequest struct {
	Devices []DeviceTarget
	// Mode is "merge" or "replace".
	Mode string
	// RevertIn is the seconds before an unconfirmed commit rolls back; 0 means none.
	RevertIn int
	Diff     string
}

// DeviceChangeApprover asks a person whether a change may be committed. No
// approval mode answers it, nothing grants it beyond this one change, and a nil
// approver (headless runs or sub-agents) fails closed.
type DeviceChangeApprover interface {
	ApproveDeviceChange(ctx context.Context, req DeviceChangeRequest) (allow bool, err error)
}

type deviceChangeApproverContextKey struct{}

// WithDeviceChangeApprover stamps an interactive approver onto a tool execution context.
func WithDeviceChangeApprover(ctx context.Context, approver DeviceChangeApprover) context.Context {
	if approver == nil {
		return ctx
	}
	return context.WithValue(ctx, deviceChangeApproverContextKey{}, approver)
}

// DeviceChangeApproverFrom returns the approver carried by ctx.
func DeviceChangeApproverFrom(ctx context.Context) (DeviceChangeApprover, bool) {
	if ctx == nil {
		return nil, false
	}
	approver, ok := ctx.Value(deviceChangeApproverContextKey{}).(DeviceChangeApprover)
	return approver, ok && approver != nil
}
