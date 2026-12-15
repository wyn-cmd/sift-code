package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/session/control"
)

// Two entries on one file: the choice exists for the Responses wire and not for
// Chat Completions, and a panel reads which from the list rather than from the
// kind string.
const continuationConfig = `default_model = "relay/alpha"

[[providers]]
name = "relay"
kind = "responses"
base_url = "https://relay.invalid/v1"
models = ["alpha"]
default = "alpha"
api_key_env = "RELAY_API_KEY"

[[providers]]
name = "plain"
kind = "openai"
base_url = "https://plain.invalid/v1"
models = ["beta"]
default = "beta"
api_key_env = "RELAY_API_KEY"
`

func newContinuationServer(t *testing.T) *httptest.Server {
	t.Helper()
	return newContinuationServerRunning(t, "relay/alpha")
}

func newContinuationServerRunning(t *testing.T, modelRef string) *httptest.Server {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Setenv("REASONIX_CREDENTIALS_STORE", "file")
	if _, _, err := config.SetCredentialIfRevision("RELAY_API_KEY", "sk-relay", config.CredentialStoreRevision()); err != nil {
		t.Fatalf("seed credential: %v", err)
	}
	path := config.UserConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(continuationConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	bc := NewBroadcaster()
	ctrl := control.New(control.Options{
		Sink: bc, Label: "alpha", ModelRef: modelRef, SessionDir: testenv.TempDir(t),
	})
	s := New(ctrl, bc)
	s.AllowProviderEdit()
	srv := httptest.NewServer(operatorHandler(s))
	t.Cleanup(srv.Close)
	return srv
}

// continuationOf reads the two fields the panel renders the control from.
func continuationOf(t *testing.T, base, name string) (canSet bool, mode string) {
	t.Helper()
	resp, err := http.Get(base + "/providers")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []struct {
		Name               string `json:"name"`
		CanSetContinuation bool   `json:"canSetContinuation"`
		Continuation       string `json:"continuation"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	for _, p := range out {
		if p.Name == name {
			return p.CanSetContinuation, p.Continuation
		}
	}
	t.Fatalf("provider %q missing from the list", name)
	return false, ""
}
