package serve

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/platform/notify"
)

type sentLog struct {
	mu   sync.Mutex
	sent []notify.Message
}

func (s *sentLog) Send(m notify.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, m)
	return nil
}

func (s *sentLog) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sent)
}

func notifyServer(t *testing.T, sender notify.Sender) (*httptest.Server, *Hub) {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	h := NewHub(HubOptions{Notifications: notify.NewSettings(config.NotificationsConfig{}), NotifySender: sender})
	srv := httptest.NewServer(operatorHandler(h))
	t.Cleanup(srv.Close)
	return srv, h
}

func announce(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	resp, err := http.Post(srv.URL+"/notifications/feedback-reply", "application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestFeedbackReplyRouteAbsentWithoutASender(t *testing.T) {
	srv, _ := notifyServer(t, nil)
	if got := announce(t, srv); got == http.StatusNoContent {
		t.Errorf("a hub with no sender answered %d", got)
	}
}
