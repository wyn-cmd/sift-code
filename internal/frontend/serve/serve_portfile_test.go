package serve

import (
	"net/http"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/session/control"
)

func newListenerTestServer(t *testing.T) *Server {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	bc := NewBroadcaster()
	ctrl := control.New(control.Options{
		Sink:       bc,
		Label:      "listener-test",
		SessionDir: testenv.TempDir(t),
	})
	t.Cleanup(func() { ctrl.Close() })
	return New(ctrl, bc)
}

func waitForHTTP(t *testing.T, addr string) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	var lastErr error
	for range 100 {
		resp, err := client.Get("http://" + addr + "/status")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /status = %d, want 200", resp.StatusCode)
			}
			return
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("server never came up on %s: %v", addr, lastErr)
}
