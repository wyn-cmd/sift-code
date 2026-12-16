package boot

import (
	"bytes"
	"fmt"
	"testing"
)

// net_probe sends traffic, so it belongs only to the compositions that carry
// scope & approval for it; net-diag promises it cannot reach a live host.
func TestNetProbeIsInTheActiveCompositionsOnly(t *testing.T) {
	for _, comp := range []string{"builtin:sec-active", "builtin:web-pentest", "builtin:operator"} {
		if !bytes.Contains(providerRequestFor(t, comp), []byte(`"name":"net_probe"`)) {
			t.Errorf("%s lacks net_probe", comp)
		}
	}
	for _, comp := range []string{"", "builtin:net-diag", "builtin:sec-triage", "builtin:net-change"} {
		if bytes.Contains(providerRequestFor(t, comp), []byte(`"name":"net_probe"`)) {
			t.Errorf("composition %q carries net_probe, which sends traffic", comp)
		}
	}
}

// With no engagement recorded, a model call to net_probe is refused through the
// real assembly before anything is sent, & the model is told what the user must set.
func TestNetProbeWithoutAnEngagementIsRefusedThroughSecActive(t *testing.T) {
	home, root := compositionTestWorkspace(t, "openai")
	provider, bodies := callProvider(t, "net_probe", `{"check":"tcp_ping","target":"192.0.2.10"}`)
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", provider.URL+"/v1"))
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: "builtin:sec-active", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.EnsureSessionPath()
	err = ctrl.RunTurn(t.Context(), "Ping it.")
	ctrl.Close()
	if err != nil {
		t.Fatal(err)
	}
	got := bodies()
	if len(got) < 2 {
		t.Fatalf("provider saw %d requests", len(got))
	}
	if !bytes.Contains(got[1], []byte("net_probe: no engagement authorisation is recorded")) || !bytes.Contains(got[1], []byte("sift-code engagement set self_owned true")) {
		t.Errorf("the refusal does not tell the model why:\n%s", got[1])
	}
}
