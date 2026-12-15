package serve

import (
	"encoding/json"
	"io"
	"sync"
)

// refusingPage answers the commands a Session sends, and fails the navigation
// the way a dev server that is not listening does.
type refusingPage struct {
	in     chan []byte
	closed chan struct{}
	once   sync.Once
}

func (p *refusingPage) ReadMessage() ([]byte, error) {
	select {
	case m := <-p.in:
		return m, nil
	case <-p.closed:
		return nil, io.EOF
	}
}

func (p *refusingPage) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *refusingPage) WriteMessage(raw []byte) error {
	var msg struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return err
	}
	result := map[string]any{}
	switch msg.Method {
	case "Target.createTarget":
		result["targetId"] = "view-1"
	case "Target.attachToTarget":
		result["sessionId"] = "S-view-1"
	case "Page.getFrameTree":
		result["frameTree"] = map[string]any{"frame": map[string]any{"id": "F1", "url": "about:blank"}}
	case "Page.navigate":
		result["errorText"] = "net::ERR_CONNECTION_REFUSED"
	}
	reply, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
	p.in <- reply
	return nil
}
