package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/frontend/traystate"
)

// stubTray stands in for the window. TrayFold counts its own calls into the
// answer, so an implementation that read it once and cached it cannot pass.
type stubTray struct {
	mu      sync.Mutex
	live    bool
	fold    traystate.State
	reads   int
	applied []TrayPrefs
}

func (s *stubTray) IconLive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live
}

func (s *stubTray) TrayFold() traystate.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	out := s.fold
	out.Panes = s.reads
	return out
}

func (s *stubTray) ApplyTrayPrefs(p TrayPrefs) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applied = append(s.applied, p)
}

func trayServer(t *testing.T, host TrayHost) *httptest.Server {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	h := NewHub(HubOptions{Tray: host})
	srv := httptest.NewServer(operatorHandler(h))
	t.Cleanup(srv.Close)
	return srv
}

func trayGet[T any](t *testing.T, srv *httptest.Server, path string) T {
	t.Helper()
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", path, resp.StatusCode)
	}
	var out T
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func trayPut(t *testing.T, srv *httptest.Server, body string) (int, TrayPrefs) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, srv.URL+"/tray/prefs", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out TrayPrefs
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// A kernel with no window has no icon to answer for, and says so by not being
// there — which is the null a browser tab has always rendered.
func TestATraySurfaceExistsOnlyWhereAWindowDoes(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	h := NewHub(HubOptions{})
	srv := httptest.NewServer(operatorHandler(h))
	defer srv.Close()

	for _, path := range []string{"/tray/prefs", "/tray/state"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Errorf("GET %s answered 200 with no window behind it", path)
		}
	}
}

// The one state this must never produce is a hidden window with nothing left to
// bring it back, so backgrounding depends on an icon being asked for and up.
func TestBackgroundingIsRefusedWithoutAnIconToComeBackTo(t *testing.T) {
	t.Run("no icon asked for", func(t *testing.T) {
		srv := trayServer(t, &stubTray{live: true})
		if _, got := trayPut(t, srv, `{"icon":false,"closeToTray":true}`); got.CloseToTray {
			t.Errorf("prefs = %+v, want backgrounding refused with no icon", got)
		}
	})
	t.Run("icon asked for but this launch has none", func(t *testing.T) {
		srv := trayServer(t, &stubTray{live: false})
		if _, got := trayPut(t, srv, `{"icon":true,"closeToTray":true}`); got.CloseToTray {
			t.Errorf("prefs = %+v, want backgrounding refused with no icon up", got)
		}
	})
}

func awakeHub(t *testing.T) *Hub {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	return NewHub(HubOptions{Tray: &stubTray{live: true}})
}

func TestTrayRunningIsAbsentWhereThereIsNoWindow(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	srv := httptest.NewServer(operatorHandler(NewHub(HubOptions{})))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/tray/running")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	state, err := http.Get(srv.URL + "/tray/state")
	if err != nil {
		t.Fatal(err)
	}
	defer state.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode != state.StatusCode {
		t.Fatalf("GET /tray/running = %d, want what /tray/state answers (%d) without a window", resp.StatusCode, state.StatusCode)
	}
}
