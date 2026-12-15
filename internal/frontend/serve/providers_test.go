package serve

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/session/control"
	"reasonix/internal/state/history"
	"reasonix/internal/state/stats"
)

// newProviderEditServer is a server with one configured provider, its config
// and credential store redirected into the test's own home.
func newProviderEditServer(t *testing.T, workspaceRoot ...string) *Server {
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
api_key_env = "EXISTING_API_KEY"
`
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	bc := NewBroadcaster()
	root := ""
	if len(workspaceRoot) > 0 {
		root = workspaceRoot[0]
	}
	ctrl := control.New(control.Options{
		Sink: bc, Label: "model-a", ModelRef: "existing/model-a", SessionDir: testenv.TempDir(t), WorkspaceRoot: root,
	})
	t.Cleanup(ctrl.Close)
	closeSharedCatalogsOnCleanup(t)
	return New(ctrl, bc)
}

// closeSharedCatalogsOnCleanup releases the usage and history catalogs before the
// test's home is removed. They are process-wide, cached per home rather than owned
// by a controller or hub, so no Close reaches them — right in production, wrong
// here: Windows will not unlink an open file, failing a test that already passed.
// Any test pointing REASONIX_HOME at a TempDir needs this.
func closeSharedCatalogsOnCleanup(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = stats.CloseUsageCatalogs(ctx)
		_ = history.CloseSharedCatalog(ctx)
	})
}

func postProvider(t *testing.T, base, path, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(base+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func readAllString(resp *http.Response) (string, error) {
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return b.String(), nil
		}
	}
}
