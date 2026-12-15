package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"reasonix/internal/contract/config"
)

func TestTitleWithoutDedicatedModelStillGenerates(t *testing.T) {
	s := newProviderEditServer(t)
	t.Setenv("EXISTING_API_KEY", "test-key")
	models := make(chan string, 1)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		models <- req.Model
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Login fix\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer endpoint.Close()
	cfg := config.LoadForEdit(config.UserConfigPath())
	cfg.Providers[0].BaseURL = endpoint.URL
	cfg.Agent.TitleModel = ""
	if err := cfg.SaveTo(config.UserConfigPath()); err != nil {
		t.Fatal(err)
	}
	if err := s.initTitleProvider(); err != nil {
		t.Fatal(err)
	}
	if got := s.generateTitle(context.Background(), "fix login"); got != "Login fix" {
		t.Fatalf("title = %q with no dedicated model, want Login fix from the chat model", got)
	}
	if got := <-models; got != "model-a" {
		t.Fatalf("title request model = %q, want model-a", got)
	}
}
