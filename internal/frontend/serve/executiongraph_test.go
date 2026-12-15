package serve

import (
	"encoding/json"
	"sync"
	"testing"

	"reasonix/internal/contract/agentgraph"
	"reasonix/internal/session/control"
)

// settlingController fires a transition while the rebuild is running, which is
// the instant a bootstrap has to survive: durable facts change and a frame is
// numbered between the handler's two reads. It wraps a real controller so the
// handler under test is the production one.
type settlingController struct {
	control.SessionAPI
	onRebuild func()
	once      sync.Once
}

func (c *settlingController) ExecutionGraph() control.ExecutionGraphSnapshot {
	c.once.Do(c.onRebuild)
	return c.SessionAPI.ExecutionGraph()
}

// deltaOf pulls the graph delta out of a wire frame the way a client does.
func deltaOf(t *testing.T, frame json.RawMessage) agentgraph.Delta {
	t.Helper()
	var wire struct {
		Kind  string            `json:"kind"`
		Graph *agentgraph.Delta `json:"graph"`
	}
	if err := json.Unmarshal(frame, &wire); err != nil {
		t.Fatalf("decode frame: %v", err)
	}
	if wire.Kind != "graph_delta" || wire.Graph == nil {
		return agentgraph.Delta{}
	}
	return *wire.Graph
}
