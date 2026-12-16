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

type approverProbe struct{ saw chan [2]bool }

func (approverProbe) Name() string            { return "approver_probe" }
func (approverProbe) Description() string     { return "reports which approvers the call can reach" }
func (approverProbe) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (approverProbe) ReadOnly() bool          { return true }
func (p approverProbe) Execute(ctx context.Context, _ json.RawMessage) (string, error) {
	_, scan := tool.ActiveScanApproverFrom(ctx)
	_, box := tool.ContainerStartApproverFrom(ctx)
	p.saw <- [2]bool{scan, box}
	return "ok", nil
}

type yesApprover struct{}

func (yesApprover) ApproveActiveScan(context.Context, tool.ActiveScanRequest) (bool, error) {
	return true, nil
}

func (yesApprover) ApproveContainerStart(context.Context, tool.ContainerStartRequest) (bool, error) {
	return true, nil
}

// A sub-agent's tool calls run under the context its parent's call ran under, so the consent paths
// the user holds (active scan, container start) reach it; without them it could never be asked.
func TestSubagentToolCallReachesTheParentsConsentPaths(t *testing.T) {
	probe := approverProbe{saw: make(chan [2]bool, 1)}
	reg := tool.NewRegistry()
	reg.Add(probe)
	prov := &scriptedProvider{name: "p", turns: [][]provider.Chunk{
		{toolCallChunk("c1", "approver_probe", `{}`), {Type: provider.ChunkDone}},
		{{Type: provider.ChunkText, Text: "done"}, {Type: provider.ChunkDone}},
	}}
	parent := tool.WithContainerStartApprover(tool.WithActiveScanApprover(context.Background(), yesApprover{}), yesApprover{})
	if _, err := RunSubAgentWithSession(parent, prov, reg, sessionstore.NewSession(""), "go", Options{SubagentDepth: 1}, event.Discard); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-probe.saw:
		t.Logf("sub-agent saw active-scan=%v container-start=%v", got[0], got[1])
		if got != [2]bool{true, true} {
			t.Fatalf("sub-agent reached approvers %v, want both", got)
		}
	default:
		t.Fatal("the probe never ran")
	}
}
