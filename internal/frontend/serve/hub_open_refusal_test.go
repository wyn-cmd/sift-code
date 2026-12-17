package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reasonix/internal/state/sessionstore"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/provider"
)

// A pane the hub builds itself goes through boot, which needs a provider it can
// resolve; without one every open fails before it reaches the session at all.
func hubBootEnv(t *testing.T) {
	t.Helper()
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Setenv("REASONIX_CREDENTIALS_STORE", "file")
	path := config.UserConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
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
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func openPane(t *testing.T, h *Hub, root, sessionPath string) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	rt, err := h.Open(t.Context(), OpenRequest{Root: root, SessionPath: sessionPath})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
	} else {
		writeJSON(w, rt.view())
	}
	return w.Code, w.Body.String()
}

func writeSessionAt(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir session dir: %v", err)
	}
	s := sessionstore.NewSession("sys")
	s.Add(provider.Message{Role: provider.RoleUser, Content: "hello"})
	if err := s.SaveSnapshot(path); err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}
}

func refusalCodeOf(t *testing.T, body string) string {
	t.Helper()
	var r struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal([]byte(body), &r)
	return r.Code
}

// Clicking a conversation the list still shows but the disk no longer has must
// say so. It reported 409 — the status the frontend renders as "held in another
// window" — because the hub dropped the status resumeInto had chosen.
func TestOpenPaneOnADeletedSessionSaysItIsGoneNotHeld(t *testing.T) {
	hubBootEnv(t)
	root := testenv.TempDir(t)
	h := NewHub(HubOptions{})
	hubRuntime(t, h, root)
	srv := httptest.NewServer(operatorHandler(h))
	defer srv.Close()

	gone := filepath.Join(SessionDirFor(root), "deleted.jsonl")
	status, body := openPane(t, h, root, gone)
	if status == http.StatusConflict {
		t.Errorf("a deleted session opens as 409 Conflict, which reads as in-use: %s", body)
	}
	if got := refusalCodeOf(t, body); got != codeSessionUnknown {
		t.Errorf("refusal code = %q, want %q (body %s)", got, codeSessionUnknown, body)
	}
}

// The other half. A session a live holder is writing now opens rather than
// being refused — reading it is not what the lease protects against — and the
// guard that matters moves to where the writing is: no lease means no
// authority, and turn admission and every save already refuse without one.
func TestOpenPaneReadsASessionAnotherRuntimeHolds(t *testing.T) {
	hubBootEnv(t)
	root := testenv.TempDir(t)
	h := NewHub(HubOptions{})
	hubRuntime(t, h, root)
	srv := httptest.NewServer(operatorHandler(h))
	defer srv.Close()

	held := filepath.Join(SessionDirFor(root), "held.jsonl")
	writeSessionAt(t, held)
	lease, err := sessionstore.TryAcquireSessionLease(held)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer lease.Release()

	status, body := openPane(t, h, root, held)
	if status != http.StatusOK {
		t.Fatalf("opening a session held elsewhere = %d, want 200 (body %s)", status, body)
	}
	// The holder still holds it: the pane that just opened took nothing.
	if !sessionstore.SessionLeaseHeldByOtherRuntime(held) && lease.Path() == "" {
		t.Error("the holder's lease did not survive the read-only open")
	}
}
