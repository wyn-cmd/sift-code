package boot

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"reasonix/internal/contract/provider"
	"reasonix/internal/tools/sift"
)

// siftTaskProvider scripts one delegation: the parent hands a net_calc job to a sub-agent, the
// sub-agent runs it, & both finish. Calls are told apart by their order.
type siftTaskProvider struct {
	mu        sync.Mutex
	calls     int
	parentSaw []provider.ToolSchema
	childSaw  []string
}

func (*siftTaskProvider) Name() string { return "sift-task-ledger" }

func (p *siftTaskProvider) Stream(_ context.Context, req provider.Request) (<-chan provider.Chunk, error) {
	p.mu.Lock()
	call := p.calls
	p.calls++
	if call == 0 {
		p.parentSaw = append(p.parentSaw, req.Tools...)
	}
	if call == 1 {
		for _, s := range req.Tools {
			p.childSaw = append(p.childSaw, s.Name)
		}
	}
	p.mu.Unlock()
	ch := make(chan provider.Chunk, 2)
	switch call {
	case 0:
		ch <- provider.Chunk{Type: provider.ChunkToolCall, ToolCall: &provider.ToolCall{ID: "delegate", Name: "spawn_agents", Arguments: `{"tasks":[{"title":"Subnet maths","task":"Work out 10.24.0.0/22 with net_calc."}]}`}}
	case 1:
		ch <- provider.Chunk{Type: provider.ChunkToolCall, ToolCall: &provider.ToolCall{ID: "calc", Name: "net_calc", Arguments: `{"action":"info","cidr":"10.24.0.0/22"}`}}
	default:
		ch <- provider.Chunk{Type: provider.ChunkText, Text: "Done."}
	}
	ch <- provider.Chunk{Type: provider.ChunkDone}
	close(ch)
	return ch, nil
}

// A sub-agent started from a sift composition can use the composition's own tools, & the ledger
// names it: the same net_calc call made by the parent is "root", made by its child "subagent:1".
func TestSiftSubagentUsesTheCompositionToolsAndTheLedgerNamesIt(t *testing.T) {
	for i, mode := range []string{"builtin:sec-active", "builtin:net-diag", "builtin:operator"} {
		t.Run(mode, func(t *testing.T) {
			p := &siftTaskProvider{}
			kind := fmt.Sprintf("sift-task-ledger-%d", i)
			provider.Register(kind, func(provider.Config) (provider.Provider, error) { return p, nil })
			home, root := compositionTestWorkspace(t, kind)
			ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: mode, resolvedShell: pinnedEffectShell()})
			if err != nil {
				t.Fatal(err)
			}
			ctrl.EnsureSessionPath()
			err = ctrl.RunTurn(t.Context(), "Delegate the subnet maths.")
			ctrl.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(p.childSaw, ","), "net_calc") {
				t.Fatalf("the sub-agent was offered %v, want net_calc among them", p.childSaw)
			}
			parent := map[string]string{}
			for _, s := range p.parentSaw {
				parent[s.Name] = s.Description
			}
			for _, name := range p.childSaw {
				if _, ok := parent[name]; !ok {
					t.Errorf("the sub-agent was offered %q, which its parent was not", name)
				}
				if name == "spawn_agents" || name == "read_subagent_result" {
					t.Errorf("the sub-agent was offered %q", name)
				}
			}
			if d := parent["spawn_agents"]; !strings.Contains(d, "this session's tools") || strings.Contains(d, "three tools") {
				t.Errorf("spawn_agents still describes the three-tool limit: %s", d)
			}
			entries, check, err := sift.ReadLedger(root)
			if err != nil || !check.Intact() {
				t.Fatalf("ledger: %v, %+v", err, check)
			}
			var agents []string
			for _, e := range entries {
				if e.Kind == sift.LedgerTool && e.Tool == "net_calc" {
					agents = append(agents, e.Agent+":"+e.Outcome)
				}
			}
			if len(agents) != 1 || agents[0] != "subagent:1:ok" {
				t.Fatalf("net_calc ledger entries = %v, want one ok call by subagent:1", agents)
			}
		})
	}
}
