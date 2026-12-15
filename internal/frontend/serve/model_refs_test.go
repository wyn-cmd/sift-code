package serve

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/provider"
	"reasonix/internal/session/control"
)

const extensionModelRef = "plugin/demo/cloud/extension-chat"

// A server whose picker stocks both catalogs: the configured provider and an
// extension-hosted one, which is the pairing every plugin install produces.
func newRoleServerWithExtensionModel(t *testing.T) *Server {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Setenv("REASONIX_CREDENTIALS_STORE", "file")
	configPath := config.UserConfigPath()
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `default_model = "existing/model-a"

[[providers]]
name = "existing"
kind = "openai"
base_url = "https://example.invalid/v1"
models = ["model-a"]
default = "model-a"
api_key = "k"
`
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	bc := NewBroadcaster()
	ctrl := control.New(control.Options{
		Sink: bc, Label: "model-a", ModelRef: "existing/model-a", SessionDir: testenv.TempDir(t),
		ProviderResolver: &provider.StaticResolver{Descriptors: []provider.Descriptor{{
			Ref: extensionModelRef, Model: "extension-chat", DisplayName: "Extension Chat",
		}}},
	})
	t.Cleanup(ctrl.Close)
	closeSharedCatalogsOnCleanup(t)
	s := New(ctrl, bc)
	s.AllowProviderEdit()
	return s
}

func offeredModelRefs(t *testing.T, base string) []string {
	t.Helper()
	resp, err := http.Get(base + "/models")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Models []struct {
			Ref string `json:"ref"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	refs := make([]string, 0, len(body.Models))
	for _, m := range body.Models {
		refs = append(refs, m.Ref)
	}
	if len(refs) == 0 {
		t.Fatal("the picker offered nothing to assign")
	}
	return refs
}
