package boot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The scanner adapters must reach the provider request for the compositions
// that select them, and never for an ordinary session.
func TestSiftScannerToolsReachProviderOnlyForHardenedCompositions(t *testing.T) {
	var mu sync.Mutex
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		if _, err := body.ReadFrom(r.Body); err != nil {
			t.Error(err)
		}
		mu.Lock()
		bodies = append(bodies, body.Bytes())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"id\":\"fixture\",\"choices\":[{\"delta\":{\"content\":\"Hello.\"},\"finish_reason\":null}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer server.Close()
	home, root := compositionTestWorkspace(t, "openai")
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", server.URL+"/v1"))
	approveWorkspaceAt(t, home, root)

	all := []string{"semgrep_scan", "trivy_scan", "yara_scan", "tshark_inspect", "osquery_query", "gitleaks_scan", "kube_bench", "sigma_check", "ioc_extract", "binary_triage", "crypto_decode", "file_carve", "volatility_inspect",
		"suzieq_query", "batfish_query", "nuclei_scan", "nornir_get", "nornir_change", "cert_inspect", "report_export", "nmap_scan", "sqli_check", "ffuf_fuzz", "searchsploit_lookup", "engagement_request", "pentest_report"}
	cases := []struct {
		selection string
		want      []string
	}{
		{"", nil},
		{"builtin:sec-triage", append(slices.Clone(all[:13]), "cert_inspect", "searchsploit_lookup", "engagement_log")},
		{"builtin:net-diag", []string{"trivy_scan", "tshark_inspect", "osquery_query", "ioc_extract", "cert_inspect", "suzieq_query", "batfish_query", "nornir_get"}},
		{"builtin:sec-active", []string{"semgrep_scan", "trivy_scan", "nuclei_scan", "nmap_scan", "sqli_check", "ffuf_fuzz", "searchsploit_lookup", "report_export", "engagement_log", "engagement_request", "pentest_report"}},
		{"builtin:net-change", []string{"suzieq_query", "batfish_query", "nornir_get", "nornir_change"}},
		{"builtin:operator", all},
	}
	for _, c := range cases {
		ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: c.selection, resolvedShell: pinnedEffectShell()})
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		start := len(bodies)
		mu.Unlock()
		ctrl.EnsureSessionPath()
		err = ctrl.RunTurn(t.Context(), "Say hello.")
		ctrl.Close()
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		sent := bodies[start]
		mu.Unlock()
		if c.selection != "" {
			t.Logf("%s provider tools: %s", c.selection, toolNamesOf(sent))
		}
		if bytes.Contains(sent, []byte(`"name":"automated_record"`)) {
			t.Errorf("selection %q: contextual automated_record leaked into a normal session", c.selection)
		}
		for _, name := range all {
			has := bytes.Contains(sent, []byte(`"name":"`+name+`"`))
			want := false
			for _, w := range c.want {
				want = want || w == name
			}
			if has != want {
				t.Errorf("selection %q: tool %s in provider request = %t, want %t", c.selection, name, has, want)
			}
		}
	}
}

func toolNamesOf(body []byte) string {
	var req struct {
		Tools []struct {
			Function struct {
				Name string
			}
		}
	}
	_ = json.Unmarshal(body, &req)
	var names []string
	for _, t := range req.Tools {
		names = append(names, t.Function.Name)
	}
	return strings.Join(names, ",")
}
