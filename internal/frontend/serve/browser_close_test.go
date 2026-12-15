package serve

import (
	"context"
	"encoding/json"

	"reasonix/internal/session/control"
)

type closingPage struct {
	*refusingPage
	targets []string
}

func (p *closingPage) WriteMessage(raw []byte) error {
	var msg struct {
		ID     int
		Method string
		Params struct {
			TargetID string `json:"targetId"`
		}
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return err
	}
	if msg.Method == "Target.closeTarget" {
		p.targets = append(p.targets, msg.Params.TargetID)
		reply, _ := json.Marshal(map[string]any{"id": msg.ID, "result": map[string]any{"success": true}})
		p.in <- reply
		return nil
	}
	return p.refusingPage.WriteMessage(raw)
}

type failingBrowserClose struct {
	control.SessionAPI
	err error
}

func (c failingBrowserClose) BrowserClose(context.Context, string) error { return c.err }
