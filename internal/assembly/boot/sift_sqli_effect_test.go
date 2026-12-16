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
	"reasonix/internal/tools/sift"
)

// sqliProvider answers the first request with one sqli_check call and the second with a final message.
func sqliProvider(t *testing.T, args string) (*httptest.Server, func() [][]byte) {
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
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"sq-1","type":"function","function":{"name":"sqli_check","arguments":`+fmt.Sprintf("%q", args)+`}}]},"finish_reason":"tool_calls"}]}`+"\n\n")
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

func runSqliTurnWith(t *testing.T, scope, args string, authorised bool) ([][]byte, string, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake sqlmap is a POSIX shell script")
	}
	if !sandbox.Available() || !sandbox.EgressSupported() {
		t.Skip("OS sandbox with egress confinement unavailable on this host")
	}
	home, root := compositionTestWorkspace(t, "openai")
	bin := robustTempDir(t)
	argsFile := filepath.Join(root, "sqli-args")
	out := "[INFO] parameter 'id' is 'MySQL >= 5.0' injectable\nextracted token ghp_1234567890abcdefghijklmnopqrstuv"
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\ncat <<'OUT'\n%s\nOUT\n", argsFile, out)
	if err := os.WriteFile(filepath.Join(bin, "sqlmap"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	provider, bodies := sqliProvider(t, args)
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
	err = ctrl.RunTurn(t.Context(), "Test the staging parameter.")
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

func TestSqliCheckWithoutRecordedAuthorisationNeverRuns(t *testing.T) {
	got, argsFile, root := runSqliTurnWith(t, "[sift.sqli]\nscope = [\"10.20.0.0/24\"]\n", `{"target":"http://10.20.0.5/?id=1"}`, false)
	if !bytes.Contains(got[1], []byte("no engagement authorisation is recorded")) {
		t.Errorf("the provider was not told why the test was refused:\n%s", got[1])
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("sqlmap ran with no authorisation recorded")
	}
	ledger, err := os.ReadFile(filepath.Join(root, ".sift", "engagement", "ledger.jsonl"))
	if err != nil || !bytes.Contains(ledger, []byte(`"authorisation":"no-engagement"`)) {
		t.Errorf("the refusal is not on the ledger: %v\n%s", err, ledger)
	}
}

func TestSqliCheckInScopeReachesProviderRedacted(t *testing.T) {
	got, argsFile, _ := runSqliTurnWith(t, "[sift.sqli]\nscope = [\"10.20.0.0/24\"]\nrate_limit = 10\n", `{"target":"http://10.20.0.5/?id=1"}`, true)
	for _, want := range []string{"injectable", "[REDACTED:", ".sift/scans/sqli-"} {
		if !bytes.Contains(got[1], []byte(want)) {
			t.Errorf("second provider request lacks %q:\n%s", want, got[1])
		}
	}
	if bytes.Contains(got[1], []byte("ghp_1234567890abcdefghijklmnopqrstuv")) {
		t.Error("a token sqlmap extracted reached the provider unredacted")
	}
	argv, err := os.ReadFile(argsFile)
	if err != nil || !bytes.Contains(argv, []byte("--delay\n0.100\n")) {
		t.Errorf("sqlmap argv = %q, %v; want the configured rate limit", argv, err)
	}
}

func TestSqliCheckOutOfScopeHeadlessNeverRuns(t *testing.T) {
	got, argsFile, _ := runSqliTurnWith(t, "", `{"target":"http://10.20.0.5/?id=1"}`, true)
	if !bytes.Contains(got[1], []byte("sift-code sqli scope add 10.20.0.5")) {
		t.Errorf("the refusal did not reach the model:\n%s", got[1])
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("sqlmap ran for a target nobody approved")
	}
}

func TestSqliCheckInScopeAttackHeadlessNeverRuns(t *testing.T) {
	got, argsFile, root := runSqliTurnWith(t, "[sift.sqli]\nscope = [\"10.20.0.0/24\"]\n", `{"target":"http://10.20.0.5/?id=1","action":"dbs"}`, true)
	if !bytes.Contains(got[1], []byte("in scope")) || !bytes.Contains(got[1], []byte("database enumeration")) {
		t.Errorf("the attack refusal did not reach the model:\n%s", got[1])
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("sqlmap ran an attack with no person to approve it")
	}
	entries, check, err := sift.ReadLedger(root)
	if err != nil || !check.Intact() {
		t.Errorf("ledger integrity: %v", err)
	}
	var refused bool
	for _, e := range entries {
		refused = refused || e.Kind == sift.LedgerAuth && e.Auth == "no-approver" && e.Outcome == "refused"
	}
	if !refused {
		t.Errorf("the attack refusal was not recorded: %+v", entries)
	}
}
