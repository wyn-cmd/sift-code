package tool

import "context"

// ActiveScanRequest is a tool about to send traffic to a live target outside
// the user's configured scope. Every field is shown before anything is sent.
type ActiveScanRequest struct {
	Scanner string
	// Target is the scope entry a grant covers: a host name or an address.
	Target string
	// Addresses are what Target resolved to; the scan reaches only these.
	Addresses []string
	Profile   string
	RateLimit int
	// Action names an attack action that needs a fresh decision even on an in-scope target.
	Action string
}

// ActiveScanApprover asks a person whether a target may be scanned. No approval
// mode answers it; a person may grant it once, for the session, or always, and
// a nil approver (headless runs or sub-agents) fails closed.
type ActiveScanApprover interface {
	ApproveActiveScan(ctx context.Context, req ActiveScanRequest) (allow bool, err error)
}

type activeScanApproverContextKey struct{}

// WithActiveScanApprover stamps an interactive approver onto a tool execution context.
func WithActiveScanApprover(ctx context.Context, approver ActiveScanApprover) context.Context {
	if approver == nil {
		return ctx
	}
	return context.WithValue(ctx, activeScanApproverContextKey{}, approver)
}

// ActiveScanApproverFrom returns the approver carried by ctx.
func ActiveScanApproverFrom(ctx context.Context) (ActiveScanApprover, bool) {
	if ctx == nil {
		return nil, false
	}
	approver, ok := ctx.Value(activeScanApproverContextKey{}).(ActiveScanApprover)
	return approver, ok && approver != nil
}
