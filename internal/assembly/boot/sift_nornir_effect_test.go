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

func nornirProvider(t *testing.T, name, args string) (*httptest.Server, func() [][]byte) {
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
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"nr-1","type":"function","function":{"name":"`+name+`","arguments":`+fmt.Sprintf("%q", args)+`}}]},"finish_reason":"tool_calls"}]}`+"\n\n")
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

const nornirEffectPassword = "Lab-Passw0rd-77"

// runNornirTurn runs one turn of composition with a stand-in Nornir interpreter
// that answers the inventory and get actions.
func runNornirTurn(t *testing.T, composition, name, args string) [][]byte {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake interpreter is a POSIX shell script")
	}
	if !sandbox.Available() {
		t.Skip("OS sandbox unavailable on this host")
	}
	home, root := compositionTestWorkspace(t, "openai")
	bin := robustTempDir(t)
	script := "#!/bin/sh\nreq=\"$4\"\n" +
		"if grep -q '\"action\":\"inventory\"' \"$req\"; then printf '%s\\n' '{\"hosts\":[{\"name\":\"r1\",\"hostname\":\"10.30.0.1\",\"platform\":\"ios\"}]}'; exit 0; fi\n" +
		"if grep -q '\"action\":\"get\"' \"$req\"; then printf '%s\\n' '{\"hosts\":{\"r1\":{\"failed\":false,\"result\":{\"get_config\":{\"running\":\"username netops secret '\"$SIFT_NORNIR_PASSWORD_VALUE\"'\\napi-key ghp_1234567890abcdefghijklmnopqrstuv\"}}}}}'; exit 0; fi\n" +
		"exit 3\n"
	python := filepath.Join(bin, "python")
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIFT_NORNIR_USERNAME", "netops")
	t.Setenv("SIFT_NORNIR_PASSWORD", nornirEffectPassword)
	provider, bodies := nornirProvider(t, name, args)
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", provider.URL+"/v1"))
	writeFile(t, root, "inventory/hosts.yaml", "r1:\n  hostname: 10.30.0.1\n")
	writeFile(t, home, "config.toml", fmt.Sprintf("[sift.nornir]\npython = %q\nscope = [\"10.30.0.0/24\"]\n", python))
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: composition, resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.EnsureSessionPath()
	err = ctrl.RunTurn(t.Context(), "Check r1.")
	ctrl.Close()
	if err != nil {
		t.Fatal(err)
	}
	got := bodies()
	if len(got) < 2 {
		t.Fatalf("provider saw %d requests", len(got))
	}
	return got
}

// Device output reaches the provider with the device password and any token in
// it redacted, through the real assembly of the read-only composition.
func TestNornirGetReachesProviderWithCredentialsRedacted(t *testing.T) {
	got := runNornirTurn(t, "builtin:net-diag", "nornir_get", `{"hosts":["r1"],"getters":["get_config"]}`)
	for _, want := range []string{"## r1 (10.30.0.1, ios)", "[REDACTED:device-credential]", "[REDACTED:"} {
		if !bytes.Contains(got[1], []byte(want)) {
			t.Errorf("second provider request lacks %q:\n%s", want, got[1])
		}
	}
	for _, leak := range []string{nornirEffectPassword, "ghp_1234567890abcdefghijklmnopqrstuv"} {
		if bytes.Contains(got[1], []byte(leak)) {
			t.Errorf("%q reached the provider", leak)
		}
	}
}

// With nobody to approve it, a change is refused before any device is contacted.
func TestNornirChangeHeadlessIsRefused(t *testing.T) {
	got := runNornirTurn(t, "builtin:net-change", "nornir_change", `{"hosts":["r1"],"config":"ntp server 10.30.0.50"}`)
	if !bytes.Contains(got[1], []byte("device changes need a person to approve them")) {
		t.Errorf("the refusal did not reach the model:\n%s", got[1])
	}
}
