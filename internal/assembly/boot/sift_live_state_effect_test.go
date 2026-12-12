package boot

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// net-diag live-state tools run end to end through the real assembly so calls reach osqueryi and SuzieQ and return redacted rows to the provider.
func TestSiftLiveStateToolsReachProviderRedacted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake osqueryi is a POSIX shell script")
	}
	const leak = "ghp_1234567890abcdefghijklmnopqrstuv"
	var sqMu sync.Mutex
	var sqRequests []string
	suzieq := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sqMu.Lock()
		sqRequests = append(sqRequests, r.Method+" "+r.URL.RequestURI()+" key="+r.Header.Get("access_token"))
		sqMu.Unlock()
		fmt.Fprintf(w, `[{"hostname":"leaf01","peer":"swp1","state":"NotEstd","description":"%s"}]`, leak)
	}))
	defer suzieq.Close()

	bin := robustTempDir(t)
	osq := "#!/bin/sh\nprintf '[{\"pid\":\"42\",\"name\":\"sshd\",\"port\":\"22\",\"cmdline\":\"sshd --token " + leak + "\"}]'\n"
	if err := os.WriteFile(filepath.Join(bin, "osqueryi"), []byte(osq), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LAB_SQ_KEY", "sq-key-1")

	var mu sync.Mutex
	var bodies [][]byte
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, body)
		n := len(bodies)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		if n == 1 {
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[`+
				`{"index":0,"id":"osq-1","type":"function","function":{"name":"osquery_query","arguments":"{\"query\":\"SELECT pid, name, port FROM listening_ports JOIN processes USING (pid)\"}"}},`+
				`{"index":1,"id":"sq-1","type":"function","function":{"name":"suzieq_query","arguments":"{\"table\":\"bgp\",\"filters\":{\"state\":\"NotEstd\"}}"}}`+
				`]},"finish_reason":"tool_calls"}]}`+"\n\n")
			return
		}
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Done.\"},\"finish_reason\":\"stop\"}]}\n\n")
	}))
	defer provider.Close()

	home, root := compositionTestWorkspace(t, "openai")
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", provider.URL+"/v1"))
	writeFile(t, home, "config.toml", fmt.Sprintf("[sift.suzieq]\nurl = %q\napi_key_env = \"LAB_SQ_KEY\"\n", suzieq.URL))
	approveWorkspaceAt(t, home, root)

	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: "builtin:net-diag", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.EnsureSessionPath()
	err = ctrl.RunTurn(t.Context(), "Which BGP sessions are down and what listens on 22?")
	ctrl.Close()
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) < 2 {
		t.Fatalf("provider saw %d requests, want the tool results to come back", len(bodies))
	}
	second := bodies[1]
	for _, want := range []string{"osquery_query: 1 rows", "sshd", "suzieq_query bgp show: 1 rows", "leaf01", "[REDACTED:"} {
		if !bytes.Contains(second, []byte(want)) {
			t.Errorf("second provider request lacks %q:\n%s", want, second)
		}
	}
	if bytes.Contains(second, []byte(leak)) {
		t.Error("a secret from live state reached the provider unredacted")
	}
	sqMu.Lock()
	defer sqMu.Unlock()
	if len(sqRequests) != 1 || !strings.HasPrefix(sqRequests[0], "GET /api/v2/bgp/show?state=NotEstd key=sq-key-1") {
		t.Errorf("SuzieQ requests = %v", sqRequests)
	}
}
