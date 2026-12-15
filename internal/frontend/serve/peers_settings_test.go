package serve

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/session/control"
)

func standbyServer(t *testing.T, allowEdit bool) *httptest.Server {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	if err := os.WriteFile(config.UserConfigPath(), []byte("[peers]\nenabled = false\ndispatch = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := testenv.TempDir(t)
	path := filepath.Join(dir, "sessions", "me.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	bc := NewBroadcaster()
	ctrl := control.New(control.Options{
		Sink: bc, Label: "me", ModelRef: config.UnconfiguredRef, SessionDir: filepath.Dir(path), SessionPath: path,
		Peers: control.PeersOptions{Dir: filepath.Join(dir, "peers"), Standby: true},
	})
	t.Cleanup(ctrl.Close)
	server := New(ctrl, bc)
	if allowEdit {
		server.AllowProviderEdit()
	}
	srv := httptest.NewServer(operatorHandler(server))
	t.Cleanup(srv.Close)
	return srv
}

func getSettings(t *testing.T, base string) control.PeersSettings {
	t.Helper()
	res, err := http.Get(base + "/peers/settings")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var s control.PeersSettings
	if err := json.Unmarshal(raw, &s); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("settings = %d %s (%v)", res.StatusCode, raw, err)
	}
	return s
}
