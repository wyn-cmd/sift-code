package serve

import (
	"reasonix/internal/contract/process"
	"reasonix/internal/session/control"
)

type processSource struct {
	control.SessionAPI
	procs []process.Process
	err   error
	calls int
}

func (c *processSource) Processes() ([]process.Process, error) {
	c.calls++
	return c.procs, c.err
}
