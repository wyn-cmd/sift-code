package boot

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/agentcomposition"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/event"
	"reasonix/internal/contract/provider"
	"reasonix/internal/runtime/agent/testutil"
)

// A typed OSINT skill must be offered the lookup tools it is written around, and
// a lookup that leaves the machine must still reach the user as a card.
func TestEffectTypedOSINTSkillsLookUpAndAsk(t *testing.T) {
	for _, name := range []string{"osint-recon", "ctf-osint"} {
		t.Run(name, func(t *testing.T) {
			p := testutil.NewMock(name, call("ct", "osint_lookup", `{"check":"ct","target":"example.com"}`), testutil.Turn{Text: "done"})
			kind := "osint-skill-" + name
			provider.Register(kind, func(provider.Config) (provider.Provider, error) { return p, nil })
			home, root := compositionTestWorkspace(t, kind)
			if err := os.WriteFile(config.RootsForHome(home).UserConfigPath(), []byte("[sift.engagement]\nself_owned = true\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			approvals := make(chan string, 4)
			finished := make(chan struct{}, 4)
			ctrl, err := Build(t.Context(), Options{
				Home: home, WorkspaceRoot: root, AgentComposition: agentcomposition.BuiltinOSINT, resolvedShell: pinnedEffectShell(),
				Sink: event.FuncSink(func(e event.Event) {
					switch e.Kind {
					case event.ApprovalRequest:
						approvals <- e.Approval.ID
					case event.TurnDone:
						finished <- struct{}{}
					}
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer ctrl.Close()
			ctrl.EnsureSessionPath()
			ctrl.EnableInteractiveApproval()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()

			ctrl.Submit("/" + name + " example.com")
			asked := false
			for done := false; !done; {
				select {
				case id := <-approvals:
					asked = true
					ctrl.Approve(id, false, false, false)
				case <-finished:
					done = true
				case <-ctx.Done():
					t.Fatal("the skill never finished")
				}
			}

			reqs := p.Requests()
			if len(reqs) == 0 {
				t.Fatal("the skill made no request")
			}
			offered := toolSchemaNames(reqs[0].Tools)
			for _, want := range []string{"osint_lookup", "subfinder_scan", "osint_board", "net_probe", "media_metadata", "web_fetch"} {
				if !slices.Contains(offered, want) {
					t.Errorf("%s is not offered %s; tools=%v", name, want, offered)
				}
			}
			for _, never := range []string{"bash", "write_file", "edit_file", "multi_edit", "use_capability", "spawn_agents"} {
				if slices.Contains(offered, never) {
					t.Errorf("%s is offered %s", name, never)
				}
			}
			results := strings.Join(effectToolResults(reqs[len(reqs)-1]), "\n")
			if !asked || !strings.Contains(results, "declined") {
				t.Errorf("the lookup asked=%v, want a card the user can decline; result:\n%s", asked, results)
			}
		})
	}
}
