package boot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"reasonix/internal/base/tokencount"
)

// operatorSchemaBudget bounds what Operator mode adds to the first request. Raising it
// is a line in the diff with a reason beside it; the default session's budget is separate.
const operatorSchemaBudget = 25000

func providerRequestFor(t *testing.T, selection string) []byte {
	t.Helper()
	var sent []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		if _, err := body.ReadFrom(r.Body); err != nil {
			t.Error(err)
		}
		if sent == nil {
			sent = body.Bytes()
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"id\":\"fixture\",\"choices\":[{\"delta\":{\"content\":\"Hello.\"},\"finish_reason\":null}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer server.Close()
	home, root := compositionTestWorkspace(t, "openai")
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", server.URL+"/v1"))
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: selection, resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	ctrl.EnsureSessionPath()
	if err := ctrl.RunTurn(t.Context(), "Say hello."); err != nil {
		t.Fatal(err)
	}
	return sent
}

func toolsSchemaTokens(t *testing.T, body []byte) int {
	t.Helper()
	var req struct {
		Tools json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	return tokencount.Text(string(req.Tools))
}

// Operator mode is the one composition that carries file-mutation tools beside the
// active scanners, & it must pay for that only in its own sessions.
func TestOperatorCompositionCarriesCodingAndActiveToolsWithinItsOwnBudget(t *testing.T) {
	op := providerRequestFor(t, "builtin:operator")
	for _, name := range []string{"edit_file", "write_file", "bash", "nmap_scan", "nuclei_scan", "sqli_check", "nornir_change", "engagement_request", "pentest_report", "volatility_inspect"} {
		if !bytes.Contains(op, []byte(`"name":"`+name+`"`)) {
			t.Errorf("operator request lacks %s", name)
		}
	}
	got := toolsSchemaTokens(t, op)
	t.Logf("operator tool schemas: %d tokens (budget %d)", got, operatorSchemaBudget)
	if got > operatorSchemaBudget {
		t.Errorf("operator tool schemas are %d tokens, over the %d budget", got, operatorSchemaBudget)
	}
	def := providerRequestFor(t, "")
	for _, name := range []string{"nmap_scan", "sqli_check", "engagement_request", "nornir_change"} {
		if bytes.Contains(def, []byte(`"name":"`+name+`"`)) {
			t.Errorf("the default session carries %s", name)
		}
	}
	t.Logf("default tool schemas: %d tokens", toolsSchemaTokens(t, def))
}
