package agent

import (
	"testing"

	"reasonix/internal/contract/provider"
)

type mechanicalEffortTestProvider struct {
	sharedWindowTestProvider
	efforts []string
}

func (p *mechanicalEffortTestProvider) RequestEfforts() []string { return p.efforts }

func TestMechanicalLowEffortEligibility(t *testing.T) {
	dsFlash := &mechanicalEffortTestProvider{
		sharedWindowTestProvider: sharedWindowTestProvider{
			policy: provider.SharedWindowInputPolicy{DiscardsPriorTurnReasoning: true},
		},
		efforts: []string{"disabled", "low", "high", "max"},
	}
	dsPro := &mechanicalEffortTestProvider{
		sharedWindowTestProvider: sharedWindowTestProvider{
			policy: provider.SharedWindowInputPolicy{DiscardsPriorTurnReasoning: true},
		},
		efforts: []string{"disabled", "high", "max"},
	}
	other := &mechanicalEffortTestProvider{
		efforts: []string{"low", "high"},
	}

	makeMsgs := func(calls []provider.ToolCall, result string) []provider.Message {
		msgs := []provider.Message{
			{Role: provider.RoleUser, Content: "task"},
			{Role: provider.RoleAssistant, ToolCalls: calls},
		}
		for _, c := range calls {
			msgs = append(msgs, provider.Message{Role: provider.RoleTool, ToolCallID: c.ID, Name: c.Name, Content: result})
		}
		return msgs
	}

	cases := []struct {
		name string
		prov provider.Provider
		msgs []provider.Message
		want bool
	}{
		{
			name: "flash after use_capability describe",
			prov: dsFlash,
			msgs: makeMsgs([]provider.ToolCall{{ID: "1", Name: "use_capability", Arguments: `{"action":"describe","target":"tool:ghidra_inspect"}`}}, "schema json"),
			want: true,
		},
		{
			name: "flash after glob and todo_write",
			prov: dsFlash,
			msgs: makeMsgs([]provider.ToolCall{
				{ID: "1", Name: "glob", Arguments: `{"pattern":"*.go"}`},
				{ID: "2", Name: "todo_write", Arguments: `{}`},
			}, "ok"),
			want: true,
		},
		{
			name: "flash after use_capability call stays full effort",
			prov: dsFlash,
			msgs: makeMsgs([]provider.ToolCall{{ID: "1", Name: "use_capability", Arguments: `{"action":"call","target":"tool:semgrep_scan"}`}}, "findings"),
			want: false,
		},
		{
			name: "flash after bash stays full effort",
			prov: dsFlash,
			msgs: makeMsgs([]provider.ToolCall{{ID: "1", Name: "bash", Arguments: `{"command":"go test ./..."}`}}, "PASS"),
			want: false,
		},
		{
			name: "flash after mechanical error stays full effort",
			prov: dsFlash,
			msgs: makeMsgs([]provider.ToolCall{{ID: "1", Name: "glob", Arguments: `{"pattern":"*.go"}`}}, "error: invalid pattern"),
			want: false,
		},
		{
			name: "pro without low effort stays full effort",
			prov: dsPro,
			msgs: makeMsgs([]provider.ToolCall{{ID: "1", Name: "glob", Arguments: `{"pattern":"*.go"}`}}, "a.go"),
			want: false,
		},
		{
			name: "non-deepseek stays full effort",
			prov: other,
			msgs: makeMsgs([]provider.ToolCall{{ID: "1", Name: "glob", Arguments: `{"pattern":"*.go"}`}}, "a.go"),
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &Agent{svc: agentServices{prov: tc.prov}}
			if got := a.mechanicalLowEffortEligible(tc.msgs); got != tc.want {
				t.Fatalf("mechanicalLowEffortEligible = %v, want %v", got, tc.want)
			}
		})
	}
}
