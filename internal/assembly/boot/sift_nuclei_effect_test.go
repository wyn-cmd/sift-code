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
	"sync"
	"testing"

	"reasonix/internal/safety/sandbox"
)

// nucleiProvider answers the first request with one nuclei_scan call and the second with a final message.
func nucleiProvider(t *testing.T, args string) (*httptest.Server, func() [][]byte) {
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
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"nu-1","type":"function","function":{"name":"nuclei_scan","arguments":`+fmt.Sprintf("%q", args)+`}}]},"finish_reason":"tool_calls"}]}`+"\n\n")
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

// runNucleiTurn runs one sec-active turn with a fake nuclei on PATH and returns the
// provider requests and the file the fake records its argv in.
func runNucleiTurn(t *testing.T, scope, args string) ([][]byte, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake nuclei is a POSIX shell script")
	}
	if !sandbox.Available() || !sandbox.EgressSupported() {
		t.Skip("OS sandbox with egress confinement unavailable on this host")
	}
	home, root := compositionTestWorkspace(t, "openai")
	bin, templates := robustTempDir(t), robustTempDir(t)
	argsFile := filepath.Join(root, "nuclei-args")
	finding := `{"template-id":"exposed-env","info":{"name":"Env file","severity":"high"},"matched-at":"http://10.20.0.5/.env","extracted-results":["ghp_1234567890abcdefghijklmnopqrstuv"]}`
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\necho '%s'\n", argsFile, finding)
	if err := os.WriteFile(filepath.Join(bin, "nuclei"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NUCLEI_TEMPLATES_DIR", templates)
	provider, bodies := nucleiProvider(t, args)
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", provider.URL+"/v1"))
	writeFile(t, home, "config.toml", scope)
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: "builtin:sec-active", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.EnsureSessionPath()
	err = ctrl.RunTurn(t.Context(), "Scan the staging host.")
	ctrl.Close()
	if err != nil {
		t.Fatal(err)
	}
	got := bodies()
	if len(got) < 2 {
		t.Fatalf("provider saw %d requests", len(got))
	}
	return got, argsFile
}

// An in-scope target is scanned under the real assembly, and what nuclei
// extracted comes back to the provider redacted.
func TestNucleiScanInScopeReachesProviderRedacted(t *testing.T) {
	got, argsFile := runNucleiTurn(t, "[sift.nuclei]\nscope = [\"10.20.0.0/24\"]\nrate_limit = 30\n", `{"target":"http://10.20.0.5"}`)
	for _, want := range []string{"[high] exposed-env", "http://10.20.0.5/.env", "[REDACTED:", ".sift/scans/nuclei-"} {
		if !bytes.Contains(got[1], []byte(want)) {
			t.Errorf("second provider request lacks %q:\n%s", want, got[1])
		}
	}
	if bytes.Contains(got[1], []byte("ghp_1234567890abcdefghijklmnopqrstuv")) {
		t.Error("a token nuclei extracted reached the provider unredacted")
	}
	argv, err := os.ReadFile(argsFile)
	if err != nil || !bytes.Contains(argv, []byte("-rl\n30\n")) {
		t.Errorf("nuclei argv = %q, %v; want the configured rate limit", argv, err)
	}
}

// With nobody to ask, a target outside scope is refused before nuclei starts,
// and the model is told how the user can widen the scope.
func TestNucleiScanOutOfScopeHeadlessNeverRuns(t *testing.T) {
	got, argsFile := runNucleiTurn(t, "", `{"target":"http://10.20.0.5"}`)
	if !bytes.Contains(got[1], []byte("sift-code nuclei scope add 10.20.0.5")) {
		t.Errorf("the refusal did not reach the model:\n%s", got[1])
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("nuclei ran for a target nobody approved")
	}
}
