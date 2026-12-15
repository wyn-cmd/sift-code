package serve

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/session/control"
)

func noProviderServer(t *testing.T) *Server {
	t.Helper()
	home := testenv.TempDir(t)
	t.Setenv("REASONIX_HOME", home)
	t.Setenv("REASONIX_CREDENTIALS_STORE", "file")
	if err := os.MkdirAll(filepath.Dir(config.UserConfigPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.UserConfigPath(), []byte("providers = []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bc := NewBroadcaster()
	ctrl := control.New(control.Options{Sink: bc, Label: "none", ModelRef: config.UnconfiguredRef, SessionDir: testenv.TempDir(t)})
	return New(ctrl, bc)
}

// With no provider the window has one job: ask for a connection. The setup
// state is how it is told, and it says so by a field, not by a missing key.
func TestNoProviderOwesSetupAndSaysWhy(t *testing.T) {
	s := noProviderServer(t)
	if !s.EnableProviderSetupForListener("127.0.0.1:8787") {
		t.Fatal("setup was not enabled")
	}
	srv := httptest.NewServer(operatorHandler(s))
	defer srv.Close()
	body := getProviderSetupBody(t, srv.URL+"/provider-setup")
	if !strings.Contains(body, `"required":true`) || !strings.Contains(body, `"noProvider":true`) {
		t.Fatalf("setup state = %s, want required and noProvider", body)
	}
}

func TestATurnWithNoProviderIsRefusedWithItsOwnCode(t *testing.T) {
	s := noProviderServer(t)
	s.EnableProviderSetupForListener("127.0.0.1:8787")
	rec := httptest.NewRecorder()
	if !s.refuseKeylessTurn(rec) {
		t.Fatal("a turn with no provider was not refused")
	}
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"provider.none_configured"`) {
		t.Fatalf("refusal = %d %s, want 409 provider.none_configured", rec.Code, rec.Body.String())
	}
}
