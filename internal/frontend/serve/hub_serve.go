package serve

import (
	"context"
)

// adoptHostDecisions applies to a newly opened runtime whatever the host
// already decided for the hub, so a pane opened an hour in is not quietly less
// capable than the one the window started with.
func (h *Hub) adoptHostDecisions(rt *Runtime) {
	h.mu.RLock()
	addr, gcCtx := h.setupAddr, h.gcCtx
	h.mu.RUnlock()
	if addr != "" {
		rt.Server.EnableProviderSetupForListener(addr)
	}
	if gcCtx != nil {
		// Its own cancel, so closing one pane stops that pane's sweep rather
		// than every pane's.
		ctx, cancel := context.WithCancel(gcCtx)
		rt.stop = cancel
		rt.Server.StartRecoveryGC(ctx)
	}
}
