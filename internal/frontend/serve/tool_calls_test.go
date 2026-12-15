package serve

import (
	"reasonix/internal/session/control"
)

type callStopper struct {
	control.SessionAPI
	running map[string]bool
}

func (c *callStopper) CancelToolCall(id string) bool {
	was := c.running[id]
	delete(c.running, id)
	return was
}
