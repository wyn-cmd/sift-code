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

// A source the panel cannot fully describe: per-model prices and effort
// vocabularies, a context window, a wallet endpoint. Editing its model list must
// not cost the user any of it.
const richProviderConfig = `default_model = "rich/alpha"

[[providers]]
name = "rich"
kind = "openai"
base_url = "https://gateway.invalid/v1"
models = ["alpha", "beta"]
default = "alpha"
api_key_env = "RICH_API_KEY"
balance_url = "https://gateway.invalid/balance"
context_window = 131072
thinking = "enabled"

[providers.prices.alpha]
input = 1.0
output = 2.0
currency = "CNY"

[providers.model_overrides.beta]
supported_efforts = ["low", "high"]
default_effort = "high"
`

func newRichProviderServer(t *testing.T) *httptest.Server {
	t.Helper()
	return newRichProviderServerAs(t, func(c control.SessionAPI) control.SessionAPI { return c })
}

// newRichProviderServerAs is the same server with the controller wrapped, for
// the tests that need it to answer differently about what it is doing.
func newRichProviderServerAs(t *testing.T, wrap func(control.SessionAPI) control.SessionAPI) *httptest.Server {
	t.Helper()
	return newRichProviderServerWith(t, wrap, nil)
}

// newRichProviderServerWith also lets the test shape the controller it starts on.
func newRichProviderServerWith(t *testing.T, wrap func(control.SessionAPI) control.SessionAPI, shape func(*control.Options)) *httptest.Server {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Setenv("REASONIX_CREDENTIALS_STORE", "file")
	if _, _, err := config.SetCredentialIfRevision("RICH_API_KEY", "sk-rich", config.CredentialStoreRevision()); err != nil {
		t.Fatalf("seed credential: %v", err)
	}
	path := config.UserConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(richProviderConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	bc := NewBroadcaster()
	opts := control.Options{
		Sink: bc, Label: "alpha", ModelRef: "rich/alpha", SessionDir: testenv.TempDir(t),
		ModelEntry: richModelEntry(t),
	}
	if shape != nil {
		shape(&opts)
	}
	ctrl := control.New(opts)
	s := New(wrap(ctrl), bc)
	s.AllowProviderEdit()
	srv := httptest.NewServer(operatorHandler(s))
	t.Cleanup(srv.Close)
	return srv
}

func TestEditProviderRefusesWhatItCannotApply(t *testing.T) {
	srv := newRichProviderServer(t)

	for name, body := range map[string]string{
		"a provider that is gone":          `{"name":"nobody","models":["alpha"]}`,
		"no models":                        `{"name":"rich","models":[]}`,
		"a default outside the model list": `{"name":"rich","models":["alpha"],"default":"beta"}`,
	} {
		resp := postProvider(t, srv.URL, "/providers/edit", body)
		if resp.StatusCode == http.StatusNoContent {
			t.Errorf("%s: the edit was accepted", name)
		}
		resp.Body.Close()
	}
}

func loadEntry(t *testing.T, ref string) (*config.ProviderEntry, bool) {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.ResolveModel(ref)
}

func gaugeWindow(t *testing.T, base string) int {
	t.Helper()
	resp, err := http.Get(base + "/context")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got struct {
		Window int `json:"window"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	return got.Window
}

func idleTimeoutOf(t *testing.T, name string) int {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := cfg.Provider(name)
	if !ok {
		t.Fatalf("provider %q went missing", name)
	}
	return entry.IdleTimeoutSeconds
}

func richModelEntry(t *testing.T) *config.ProviderEntry {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := cfg.ResolveModel("rich/alpha")
	if !ok {
		t.Fatal("rich/alpha does not resolve")
	}
	return entry
}

func storedKind(t *testing.T, name string) string {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := cfg.Provider(name)
	if !ok {
		t.Fatalf("provider %q went missing", name)
	}
	return entry.Kind
}

// withIdleProvider adds a source nothing is running on, so an edit to it is a
// plain save and does not need the test controller to speak every wire.
func withIdleProvider(t *testing.T) {
	t.Helper()
	f, err := os.OpenFile(config.UserConfigPath(), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const idle = "\n[[providers]]\nname = \"idle\"\nkind = \"openai\"\nbase_url = \"https://idle.invalid/v1\"\nmodels = [\"m1\"]\ndefault = \"m1\"\ncontext_window = 131072\napi_key_env = \"IDLE_API_KEY\"\n"
	if _, err := f.WriteString(idle); err != nil {
		t.Fatal(err)
	}
}
