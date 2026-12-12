package boot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// batfishProvider answers the first request with one batfish_query call and the second with a final message, recording every request body.
func batfishProvider(t *testing.T, args string) (*httptest.Server, func() [][]byte) {
	t.Helper()
	var mu sync.Mutex
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, body)
		n := len(bodies)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		if n == 1 {
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"bf-1","type":"function","function":{"name":"batfish_query","arguments":`+fmt.Sprintf("%q", args)+`}}]},"finish_reason":"tool_calls"}]}`+"\n\n")
			return
		}
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Done.\"},\"finish_reason\":\"stop\"}]}\n\n")
	}))
	t.Cleanup(srv.Close)
	return srv, func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return append([][]byte(nil), bodies...)
	}
}

func batfishFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func runBatfishTurn(t *testing.T, port int, providerURL string) {
	t.Helper()
	home, root := compositionTestWorkspace(t, "openai")
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", providerURL+"/v1"))
	writeFile(t, root, "net/after/r1.cfg", "hostname r1\n")
	writeFile(t, home, "config.toml", fmt.Sprintf("[sift.batfish]\nport = %d\n", port))
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: "builtin:net-diag", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.EnsureSessionPath()
	err = ctrl.RunTurn(t.Context(), "Model the change in net/after.")
	ctrl.Close()
	if err != nil {
		t.Fatal(err)
	}
}

// A running Batfish service is reached through the real assembly, and what it answers comes back to the provider redacted.
func TestBatfishQueryReachesProviderRedacted(t *testing.T) {
	const leak = "ghp_1234567890abcdefghijklmnopqrstuv"
	tmpl, err := os.ReadFile(filepath.Join("..", "..", "tools", "sift", "testdata", "batfish", "routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	port := batfishFreePort(t)
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	bf := &httptest.Server{Listener: l, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		p := strings.TrimPrefix(r.URL.Path, "/v2")
		switch {
		case p == "/version":
			_, _ = io.WriteString(w, `{"api_version":"2.4.0"}`)
		case p == "/question_templates":
			_ = json.NewEncoder(w).Encode(map[string]string{"routes": string(tmpl)})
		case strings.HasSuffix(p, "/answer"):
			fmt.Fprintf(w, `{"status":"SUCCESS","answerElements":[{"metadata":{"columnMetadata":[{"name":"Node"},{"name":"Network"},{"name":"Tag"}]},"rows":[{"Node":{"name":"r1"},"Network":"10.0.0.0/24","Tag":"%s"}]}]}`, leak)
		case strings.Contains(p, "/work/"):
			_, _ = io.WriteString(w, `{"workstatuscode":"TERMINATEDNORMALLY"}`)
		case r.Method == http.MethodGet && strings.Contains(p, "/snapshots/"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
		}
	})}}
	bf.Start()
	defer bf.Close()

	provider, bodies := batfishProvider(t, `{"question":"routes","config_dir":"net/after"}`)
	runBatfishTurn(t, port, provider.URL)
	got := bodies()
	if len(got) < 2 {
		t.Fatalf("provider saw %d requests", len(got))
	}
	for _, want := range []string{"batfish_query routes on net/after (1 files)", "10.0.0.0/24", "[REDACTED:"} {
		if !bytes.Contains(got[1], []byte(want)) {
			t.Errorf("second provider request lacks %q:\n%s", want, got[1])
		}
	}
	if bytes.Contains(got[1], []byte(leak)) {
		t.Error("a secret from the Batfish answer reached the provider unredacted")
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(seen, "\n")
	for _, want := range []string{"POST /v2/networks/sift-code/snapshots/sift-", "PUT /v2/networks/sift-code/questions/sift_routes_", "POST /v2/networks/sift-code/work"} {
		if !strings.Contains(joined, want) {
			t.Errorf("Batfish never saw %q:\n%s", want, joined)
		}
	}
}

// A session with nobody to ask never starts a container. The model is told why, and the runtime is only ever listed, never asked to run anything.
func TestBatfishQueryHeadlessNeverStartsAContainer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake podman is a POSIX shell script")
	}
	bin := robustTempDir(t)
	logPath := filepath.Join(bin, "calls.log")
	script := "#!/bin/sh\necho \"$@\" >> " + logPath + "\n"
	if err := os.WriteFile(filepath.Join(bin, "podman"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	provider, bodies := batfishProvider(t, `{"question":"initIssues","config_dir":"net/after"}`)
	runBatfishTurn(t, batfishFreePort(t), provider.URL)
	got := bodies()
	if len(got) < 2 || !bytes.Contains(got[1], []byte("needs a person to approve it")) {
		t.Fatalf("the model was not told why the container did not start:\n%s", got[len(got)-1])
	}
	calls, _ := os.ReadFile(logPath)
	for line := range strings.SplitSeq(strings.TrimSpace(string(calls)), "\n") {
		if line != "" && !strings.HasPrefix(line, "ps ") {
			t.Fatalf("headless run asked the runtime to %q", line)
		}
	}
}
