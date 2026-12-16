package agent

import (
	"context"
	"encoding/json"
	"testing"

	"reasonix/internal/contract/event"
	"reasonix/internal/contract/provider"
	"reasonix/internal/contract/tool"
	"reasonix/internal/state/sessionstore"
)

type callerProbe struct{ got chan tool.Caller }

func (callerProbe) Name() string            { return "caller_probe" }
func (callerProbe) Description() string     { return "records the calling agent" }
func (callerProbe) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (callerProbe) ReadOnly() bool          { return true }
func (p callerProbe) Execute(ctx context.Context, _ json.RawMessage) (string, error) {
	c, ok := tool.CallerFrom(ctx)
	if !ok {
		c = tool.Caller{Depth: -1}
	}
	p.got <- c
	return "ok", nil
}

// Every tool call carries the depth of the agent that made it, so a tool that records who acted
// (the engagement ledger) can tell the root agent from a sub-agent.
func TestToolCallsCarryTheCallingAgentsDepth(t *testing.T) {
	for _, depth := range []int{0, 1, 3} {
		probe := callerProbe{got: make(chan tool.Caller, 1)}
		reg := tool.NewRegistry()
		reg.Add(probe)
		prov := &scriptedProvider{name: "p", turns: [][]provider.Chunk{
			{toolCallChunk("c1", "caller_probe", `{}`), {Type: provider.ChunkDone}},
			{{Type: provider.ChunkText, Text: "done"}, {Type: provider.ChunkDone}},
		}}
		a := New(prov, reg, sessionstore.NewSession(""), Options{SubagentDepth: depth}, event.Discard)
		if err := a.Run(context.Background(), "go"); err != nil {
			t.Fatalf("depth %d: %v", depth, err)
		}
		select {
		case c := <-probe.got:
			if c.Depth != depth {
				t.Errorf("a depth-%d agent's call carried depth %d", depth, c.Depth)
			}
		default:
			t.Errorf("depth %d: the probe tool never ran", depth)
		}
	}
}
