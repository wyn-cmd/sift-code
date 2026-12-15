package serve

import (
	"reasonix/internal/session/control"
	"reasonix/internal/tools/jobs"
)

type jobPeeker struct {
	control.SessionAPI
	peek  jobs.Peek
	known bool
	asked []int
}

func (c *jobPeeker) JobPeek(_ string, max int) (jobs.Peek, bool) {
	c.asked = append(c.asked, max)
	return c.peek, c.known
}
