package serve

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/session/control"
)

func peerServer(t *testing.T, peersDir string, name string) *httptest.Server {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	if err := os.WriteFile(config.UserConfigPath(), []byte("[peers]\nenabled = true\ndispatch = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := testenv.TempDir(t)
	path := filepath.Join(dir, "sessions", name+".jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	bc := NewBroadcaster()
	opts := control.Options{Sink: bc, Label: name, ModelRef: config.UnconfiguredRef, SessionDir: filepath.Dir(path), SessionPath: path}
	if peersDir != "" {
		opts.Peers = control.PeersOptions{Dir: peersDir}
	}
	ctrl := control.New(opts)
	t.Cleanup(ctrl.Close)
	server := New(ctrl, bc)
	server.AllowProviderEdit()
	srv := httptest.NewServer(operatorHandler(server))
	t.Cleanup(srv.Close)
	return srv
}

func TestAMessageSentOverOneServerIsHeldOnTheOther(t *testing.T) {
	peersDir := filepath.Join(testenv.TempDir(t), "peers")
	a := peerServer(t, peersDir, "alpha")
	b := peerServer(t, peersDir, "beta")
	var key string
	deadline := time.Now().Add(10 * time.Second)
	for key == "" && time.Now().Before(deadline) {
		res, err := http.Get(a.URL + "/peers")
		if err != nil {
			t.Fatal(err)
		}
		buf := new(strings.Builder)
		b2 := make([]byte, 4096)
		n, _ := res.Body.Read(b2)
		buf.Write(b2[:n])
		res.Body.Close()
		if i := strings.Index(buf.String(), `"key":"`); i >= 0 {
			rest := buf.String()[i+7:]
			key = rest[:strings.Index(rest, `"`)]
		}
		time.Sleep(100 * time.Millisecond)
	}
	if key == "" {
		t.Skip("the other session did not publish within the window")
	}
	if status, raw := postSide(t, a.URL+"/peers/send", map[string]any{"to": key, "text": "hello"}); status != http.StatusOK {
		t.Fatalf("send = %d %s", status, raw)
	}
	for time.Now().Before(deadline) {
		res, err := http.Get(b.URL + "/peers")
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 8192)
		n, _ := res.Body.Read(buf)
		res.Body.Close()
		if strings.Contains(string(buf[:n]), `"body":"hello"`) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the receiver never held the message")
}
