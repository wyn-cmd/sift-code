package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func writeBlackboxScope(t *testing.T, root, host string) {
	t.Helper()
	dir := filepath.Join(root, ".sift", "blackbox")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scope"), []byte(host+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func callBlackbox(t *testing.T, tool *blackboxWebTool, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tool.Execute(context.Background(), raw)
	if err != nil {
		t.Fatalf("blackbox_web(%v): %v", args["action"], err)
	}
	return out
}

func TestBlackboxWebRequiresScopeAndRefusesOutOfScope(t *testing.T) {
	root := testenv.TempDir(t)
	tool := newBlackboxWebTool(root)
	_, err := tool.Execute(context.Background(), json.RawMessage(`{"action":"crawl","url":"http://127.0.0.1:1/"}`))
	if err == nil || !strings.Contains(err.Error(), "no scope") {
		t.Fatalf("err = %v, want scope refusal", err)
	}
	writeBlackboxScope(t, root, "app.example.test")
	_, err = tool.Execute(context.Background(), json.RawMessage(`{"action":"request","url":"http://other.example.test/"}`))
	if err == nil || !strings.Contains(err.Error(), "outside scope") {
		t.Fatalf("err = %v, want outside scope refusal", err)
	}
}

func TestBlackboxWebCrawlRecordsEndpointsAndPathMatrixDedupes(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/":
			w.Header().Set("Server", "Werkzeug/3.0")
			fmt.Fprint(w, `<a href="/files?path=docs/readme.txt">docs</a><script>fetch("/api/status?verbose=1")</script>`)
		case "/files", "/api/status":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "blocked")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	root := testenv.TempDir(t)
	tool := newBlackboxWebTool(root)
	writeBlackboxScope(t, root, u.Hostname())

	out := callBlackbox(t, tool, map[string]any{"action": "crawl", "url": server.URL + "/"})
	if !strings.Contains(out, "/files") || !strings.Contains(out, "/api/status") || !strings.Contains(out, "werkzeug") {
		t.Fatalf("crawl output missing discovery:\n%s", out)
	}
	matrixURL := server.URL + "/files?path=docs/readme.txt"
	out = callBlackbox(t, tool, map[string]any{"action": "path_matrix", "url": matrixURL, "target_file": "/etc/passwd"})
	if !strings.Contains(out, "distinct_classes=1") || !strings.Contains(out, "probes=") {
		t.Fatalf("path_matrix output unexpected:\n%s", out)
	}
	before := hits
	out = callBlackbox(t, tool, map[string]any{"action": "path_matrix", "url": matrixURL, "target_file": "/etc/passwd"})
	if !strings.Contains(out, "skipped_tested=") || hits != before {
		t.Fatalf("second path_matrix re-sent probes:\n%s (hits %d->%d)", out, before, hits)
	}
	status := callBlackbox(t, tool, map[string]any{"action": "status"})
	if !strings.Contains(status, "/files") || !strings.Contains(status, "auth-boundary matrix not run") {
		t.Fatalf("status = %s", status)
	}
}

func TestBlackboxWebAuthMatrixSurfacesDistinctResponseAndNotes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Admin") == "true" {
			fmt.Fprint(w, "secret panel")
			return
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "admin session required")
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	root := testenv.TempDir(t)
	tool := newBlackboxWebTool(root)
	writeBlackboxScope(t, root, u.Hostname())

	out := callBlackbox(t, tool, map[string]any{"action": "auth_matrix", "url": server.URL + "/admin"})
	if !strings.Contains(out, "interesting=") || !strings.Contains(out, "X-Admin") || !strings.Contains(out, "secret panel") {
		t.Fatalf("auth_matrix did not surface X-Admin response:\n%s", out)
	}
	callBlackbox(t, tool, map[string]any{"action": "note", "kind": "deadend", "summary": "no traversal"})
	status := callBlackbox(t, tool, map[string]any{"action": "status"})
	if !strings.Contains(status, "[deadend] no traversal") {
		t.Fatalf("status missing note:\n%s", status)
	}
}
