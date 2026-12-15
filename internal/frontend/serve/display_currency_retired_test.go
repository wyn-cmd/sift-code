package serve

import (
	"reasonix/internal/session/control"
)

type currencySelectionGate struct {
	*control.Controller
	selected chan struct{}
	release  chan struct{}
}

func (c *currencySelectionGate) SaveDisplayCurrency(mode string) error {
	close(c.selected)
	<-c.release
	return c.Controller.SaveDisplayCurrency(mode)
}
