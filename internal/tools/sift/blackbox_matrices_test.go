package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestBlackboxInjectMatrixDetectsReflectionAndSSTI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q == "{{7*7}}" {
			fmt.Fprint(w, "computed 49")
			return
		}
		fmt.Fprintf(w, "<html>%s</html>", html.EscapeString(q))
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	root := testenv.TempDir(t)
	tool := newBlackboxWebTool(root)
	writeBlackboxScope(t, root, u.Hostname())

	out := callBlackbox(t, tool, map[string]any{"action": "inject_matrix", "url": server.URL + "/search?q=hi", "param": "q", "max_probes": 20})
	for _, want := range []string{"inject_matrix", "reflection token", "reflected", "template {{7*7}}", "template expression evaluated", "html context", "HTML-escaped"} {
		if !strings.Contains(out, want) {
			t.Errorf("inject_matrix output lacks %q:\n%s", want, out)
		}
	}
	status := callBlackbox(t, tool, map[string]any{"action": "status"})
	if strings.Contains(status, "injection matrix not run") {
		t.Errorf("status still reports injection matrix unrun:\n%s", status)
	}
}

func TestBlackboxRedirectMatrixDetectsOpenRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if next := r.URL.Query().Get("next"); next != "" {
			w.Header().Set("Location", next)
			w.WriteHeader(http.StatusFound)
			return
		}
		fmt.Fprint(w, "home")
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	root := testenv.TempDir(t)
	tool := newBlackboxWebTool(root)
	writeBlackboxScope(t, root, u.Hostname())

	out := callBlackbox(t, tool, map[string]any{"action": "redirect_matrix", "url": server.URL + "/go", "param": "next", "max_probes": 6})
	for _, want := range []string{"redirect_matrix", "param=next", "sift-redirect.invalid", "open redirect", "location="} {
		if !strings.Contains(out, want) {
			t.Errorf("redirect_matrix output lacks %q:\n%s", want, out)
		}
	}
}

func TestBlackboxIDORMatrixComparesTwoIdentities(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/doc" {
			http.NotFound(w, r)
			return
		}
		id := r.URL.Query().Get("id")
		switch r.Header.Get("Authorization") {
		case "Bearer A":
			fmt.Fprintf(w, "secret-doc-%s", id)
		case "Bearer B":
			if id == "1" {
				fmt.Fprint(w, "secret-doc-1")
				return
			}
			http.Error(w, "denied", http.StatusForbidden)
		default:
			http.Error(w, "login", http.StatusUnauthorized)
		}
	}))
	defer server.Close()
	root := testenv.TempDir(t)
	for name, body := range map[string]string{
		"a.http": "GET /doc?id=1 HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer A\r\n\r\n",
		"b.http": "GET /doc?id=1 HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer B\r\n\r\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := url.Parse(server.URL)
	tool := newBlackboxWebTool(root)
	writeBlackboxScope(t, root, u.Hostname())

	out := callBlackbox(t, tool, map[string]any{
		"action": "idor_matrix", "url": server.URL + "/doc?id=1",
		"request_file": "a.http", "second_request_file": "b.http", "max_probes": 8,
	})
	for _, want := range []string{"idor_matrix", "identity B matches identity A", "id=1", "possible IDOR/BOLA"} {
		if !strings.Contains(out, want) {
			t.Errorf("idor_matrix output lacks %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"Bearer A", "Bearer B"} {
		if strings.Contains(out, leak) {
			t.Errorf("idor_matrix leaked identity header %q:\n%s", leak, out)
		}
	}
}

func TestBlackboxImportWritesRequestFileFromHARAndRaw(t *testing.T) {
	root := testenv.TempDir(t)
	har := `{"log":{"entries":[{"request":{"method":"POST","url":"https://app.example/api?x=1","headers":[{"name":"Host","value":"app.example"},{"name":"Authorization","value":"Bearer HARSECRET"},{"name":"Cookie","value":"sid=COOKIESECRET"},{"name":"Content-Type","value":"application/json"}],"postData":{"text":"{\"a\":\"BODYSECRET\"}"}}}]}}`
	if err := os.WriteFile(filepath.Join(root, "capture.har"), []byte(har), 0o600); err != nil {
		t.Fatal(err)
	}
	tool := newBlackboxWebTool(root)
	out := callBlackbox(t, tool, map[string]any{"action": "import", "path": "capture.har", "har_index": 0})
	for _, want := range []string{"imported HAR", ".sift/requests/", "host=app.example", "method=POST", "api?x=1"} {
		if !strings.Contains(out, want) {
			t.Errorf("import output lacks %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{"HARSECRET", "COOKIESECRET", "BODYSECRET"} {
		if strings.Contains(out, secret) {
			t.Errorf("import output leaked %q:\n%s", secret, out)
		}
	}
	files, err := filepath.Glob(filepath.Join(root, ".sift", "requests", "*.http"))
	if err != nil || len(files) != 1 {
		t.Fatalf("imported request files = %v, err %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	req, err := parseHTTPRequestFile(raw)
	if err != nil {
		t.Fatalf("imported HAR request is unparsable: %v\n%s", err, raw)
	}
	if req.method != "POST" || req.host != "app.example" || req.target != "/api?x=1" || req.body != `{"a":"BODYSECRET"}` {
		t.Errorf("imported request = %+v\n%s", req, raw)
	}
	if req.header("authorization") != "Bearer HARSECRET" || req.header("cookie") != "sid=COOKIESECRET" {
		t.Errorf("imported request lost auth headers:\n%s", raw)
	}

	rawReq := "GET /home HTTP/1.1\r\nHost: raw.example\r\nCookie: sid=RAWSECRET\r\n\r\n"
	if err := os.WriteFile(filepath.Join(root, "raw.http"), []byte(rawReq), 0o600); err != nil {
		t.Fatal(err)
	}
	out = callBlackbox(t, tool, map[string]any{"action": "import", "path": "raw.http"})
	if !strings.Contains(out, "imported raw request") || !strings.Contains(out, "host=raw.example") || strings.Contains(out, "RAWSECRET") {
		t.Errorf("raw import output:\n%s", out)
	}
	if _, err := tool.Execute(context.Background(), mustJSON(t, map[string]any{"action": "import", "path": "../outside.har"})); err == nil {
		t.Error("out-of-workspace import path accepted")
	}
	if _, err := tool.Execute(context.Background(), mustJSON(t, map[string]any{"action": "import", "path": "capture.har", "har_index": 9})); err == nil {
		t.Error("out-of-range HAR index accepted")
	}
}

func TestBlackboxOpenAPIInventory(t *testing.T) {
	root := testenv.TempDir(t)
	spec := `{"openapi":"3.0.3","info":{"title":"Demo API","version":"1.2"},"servers":[{"url":"https://api.example"}],"paths":{"/users":{"get":{"parameters":[{"name":"limit","in":"query"}]},"post":{"requestBody":{"content":{"application/json":{}}}}},"/users/{id}":{"parameters":[{"name":"id","in":"path"}],"delete":{}}}}`
	if err := os.WriteFile(filepath.Join(root, "openapi.json"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	tool := newBlackboxWebTool(root)
	out := callBlackbox(t, tool, map[string]any{"action": "openapi", "path": "openapi.json"})
	for _, want := range []string{"openapi", "Demo API", "/users", "GET", "POST", "DELETE", "/users/{id}", "id"} {
		if !strings.Contains(out, want) {
			t.Errorf("openapi output lacks %q:\n%s", want, out)
		}
	}
	status := callBlackbox(t, tool, map[string]any{"action": "status"})
	if !strings.Contains(status, "/users/{id}") || !strings.Contains(status, "methods=[DELETE]") {
		t.Errorf("openapi endpoints not recorded:\n%s", status)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
