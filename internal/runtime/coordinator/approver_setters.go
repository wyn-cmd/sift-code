package coordinator

import "reasonix/internal/contract/tool"

// SetActiveScanApprover propagates the active-scan consent path to both tool-using agents in two-model mode.
func (c *Coordinator) SetActiveScanApprover(g tool.ActiveScanApprover) {
	if c == nil {
		return
	}
	if c.plannerAgent != nil {
		c.plannerAgent.SetActiveScanApprover(g)
	}
	if c.executor != nil {
		c.executor.SetActiveScanApprover(g)
	}
}

// SetDeviceChangeApprover propagates the device-change consent path to both tool-using agents in two-model mode.
func (c *Coordinator) SetDeviceChangeApprover(g tool.DeviceChangeApprover) {
	if c == nil {
		return
	}
	if c.plannerAgent != nil {
		c.plannerAgent.SetDeviceChangeApprover(g)
	}
	if c.executor != nil {
		c.executor.SetDeviceChangeApprover(g)
	}
}
