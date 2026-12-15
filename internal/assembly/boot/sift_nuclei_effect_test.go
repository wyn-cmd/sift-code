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

	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/sift"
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
	got, argsFile, _ := runNucleiTurnIn(t, scope, args)
	return got, argsFile
}

// runNucleiTurnIn is runNucleiTurn that also returns the workspace root.
func runNucleiTurnIn(t *testing.T, scope, args string) ([][]byte, string, string) {
	t.Helper()
	return runNucleiTurnWith(t, scope, args, true)
}

// runNucleiTurnWith is runNucleiTurnIn with the recorded engagement authorisation optional.
func runNucleiTurnWith(t *testing.T, scope, args string, authorised bool) ([][]byte, string, string) {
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
	if authorised {
		scope = withTestAuthority(scope)
	}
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
	return got, argsFile, root
}

// With no authorisation recorded, an in-scope target is refused before nuclei starts,
// the provider is told why, & the ledger holds the refusal.
func TestNucleiScanWithoutRecordedAuthorisationNeverRuns(t *testing.T) {
	got, argsFile, root := runNucleiTurnWith(t, "[sift.nuclei]\nscope = [\"10.20.0.0/24\"]\n", `{"target":"http://10.20.0.5"}`, false)
	if !bytes.Contains(got[1], []byte("no engagement authorisation is recorded")) {
		t.Errorf("the provider was not told why the scan was refused:\n%s", got[1])
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("nuclei ran with no authorisation recorded")
	}
	ledger, err := os.ReadFile(filepath.Join(root, ".sift", "engagement", "ledger.jsonl"))
	if err != nil || !bytes.Contains(ledger, []byte(`"authorisation":"no-engagement"`)) {
		t.Errorf("the refusal is not on the ledger: %v\n%s", err, ledger)
	}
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

// A scan under the real assembly leaves the ledger the report is built from:
// the authorisation basis, the tool call & the saved file with its hash.
func TestNucleiScanLeavesAnIntactEngagementLedger(t *testing.T) {
	_, _, root := runNucleiTurnIn(t, "[sift.nuclei]\nscope = [\"10.20.0.0/24\"]\n[sift.engagement]\nname = \"Acme external\"\n", `{"target":"http://10.20.0.5"}`)
	entries, check, err := sift.ReadLedger(root)
	if err != nil || !check.Intact() {
		t.Fatalf("ledger: %v, %+v", err, check)
	}
	var auth, call, artifact bool
	for _, e := range entries {
		switch {
		case e.Kind == sift.LedgerAuth && e.Tool == "nuclei_scan" && e.Auth == "scope" && e.Outcome == "granted" && e.Engagement == "Acme external":
			auth = true
		case e.Kind == sift.LedgerTool && e.Tool == "nuclei_scan" && e.Outcome == "ok":
			call = true
		case e.Kind == sift.LedgerArtifact && strings.HasPrefix(e.Artifact, ".sift/scans/nuclei-") && len(e.SHA256) == 64:
			artifact = true
		}
	}
	if !auth || !call || !artifact {
		t.Fatalf("auth=%v call=%v artifact=%v in %+v", auth, call, artifact, entries)
	}
}

// A closed testing window stops an in-scope scan before nuclei starts, tells
// the model why, & is itself recorded.
func TestNucleiScanOutsideTheTestingWindowNeverRuns(t *testing.T) {
	got, argsFile, root := runNucleiTurnIn(t, "[sift.nuclei]\nscope = [\"10.20.0.0/24\"]\n[sift.engagement]\nwindow_end = \"2020-01-31\"\n", `{"target":"http://10.20.0.5"}`)
	if !bytes.Contains(got[1], []byte("the engagement testing window is closed: it closed 2020-01-31")) {
		t.Errorf("the refusal did not reach the model:\n%s", got[1])
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("nuclei ran outside the testing window")
	}
	entries, _, _ := sift.ReadLedger(root)
	var refused bool
	for _, e := range entries {
		refused = refused || e.Kind == sift.LedgerAuth && e.Auth == "outside-window" && e.Outcome == "refused"
	}
	if !refused {
		t.Errorf("the refusal was not recorded: %+v", entries)
	}
}
