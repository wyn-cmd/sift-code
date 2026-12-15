package serve

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/state/workspacelist"
)

func schedulesServer(t *testing.T) (string, string) {
	t.Helper()
	s := newProviderEditServer(t)
	s.AllowProviderEdit()
	srv := httptest.NewServer(operatorHandler(s))
	t.Cleanup(srv.Close)
	ws := testenv.TempDir(t)
	trustServeFolder(t, ws)
	return srv.URL, ws
}

// trustServeFolder remembers dir as a project and marks it trusted.
func trustServeFolder(t *testing.T, dir string) {
	t.Helper()
	list := filepath.Join(config.MemoryUserDir(), workspacelist.FileName)
	if err := workspacelist.Update(context.Background(), list, false, func(l *workspacelist.List) error {
		l.Paths = append(l.Paths, dir)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := config.NewProjectGrantStore(config.RootsForHome("").Home()).SetTrust(dir, config.WorkspaceTrusted); err != nil {
		t.Fatal(err)
	}
}

func scheduleDraft(ws string) map[string]any {
	return map[string]any{"label": "morning", "everySec": 7200, "workspace": ws, "prompt": "summarize the TODOs"}
}

func mustDecode(t *testing.T, raw []byte, into any) {
	t.Helper()
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
}
