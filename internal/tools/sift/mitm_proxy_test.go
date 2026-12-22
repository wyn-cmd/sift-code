package sift

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func newTestMITMProxy(t *testing.T, scope []string, upstream *http.Transport) *mitmProxyTool {
	t.Helper()
	root := testenv.TempDir(t)
	h := scannerHost{root: root, eng: testAuthority, limits: &targetLimits{}}
	ep := WebCrawlEndpoint{
		Scope:     func() []string { return scope },
		RateLimit: 10,
	}
	tool := newMITMProxyTool(h, ep)
	tool.resolve = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	tool.upstream = upstream
	t.Cleanup(func() { _ = tool.stop() })
	return tool
}

func TestMITMProxyHTTPScopeRedactionAndReplay(t *testing.T) {
	var seenCookies []string
	var seenPaths []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookies = append(seenCookies, r.Header.Get("Cookie"))
		seenPaths = append(seenPaths, r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid=supersecretcookie999; HttpOnly")
		w.Header().Set("X-Debug", "ok")
		_, _ = w.Write([]byte(`{"path":"` + r.URL.RequestURI() + `"}`))
	}))
	defer backend.Close()

	bu, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	tool := newTestMITMProxy(t, []string{bu.Hostname()}, nil)

	startOut, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"start","target":"`+backend.URL+`"}`))
	if err != nil {
		t.Fatalf("start failed: %v", err)
	}
	if !strings.Contains(startOut, "status: running") || !strings.Contains(startOut, ".sift/proxy/ca.pem") {
		t.Fatalf("unexpected start output:\n%s", startOut)
	}

	proxyURL, err := url.Parse("http://" + tool.addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// 1. Approved host passes through and is captured.
	req, _ := http.NewRequest("GET", backend.URL+"/api/items?q=1", nil)
	req.Header.Set("Cookie", "session=topsecretvalue123")
	req.Header.Set("Authorization", "Bearer my-secret-jwt-token")
	req.Header.Set("X-Trace", "trace-42")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied HTTP request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "/api/items?q=1") {
		t.Fatalf("unexpected proxied response: %d %s", resp.StatusCode, string(body))
	}

	// 2. Unapproved host is refused with 403 and never relayed.
	badResp, err := client.Get("http://unapproved.example.invalid/secret")
	if err != nil {
		t.Fatalf("out-of-scope request error: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope status = %d, want 403", badResp.StatusCode)
	}

	// 3. List shows the captured request.
	listOut, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"list","path_contains":"/api/items"}`))
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if !strings.Contains(listOut, "#1 GET 200") {
		t.Fatalf("unexpected list output:\n%s", listOut)
	}

	// 4. Inspect redacts Cookie, Authorization, and Set-Cookie, but keeps non-sensitive headers & body.
	inspOut, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"inspect","id":1}`))
	if err != nil {
		t.Fatalf("inspect failed: %v", err)
	}
	for _, secret := range []string{"topsecretvalue123", "my-secret-jwt-token", "supersecretcookie999"} {
		if strings.Contains(inspOut, secret) {
			t.Errorf("inspect leaked secret %q in:\n%s", secret, inspOut)
		}
	}
	if !strings.Contains(inspOut, "Cookie: [REDACTED]") || !strings.Contains(inspOut, "Authorization: [REDACTED]") || !strings.Contains(inspOut, "Set-Cookie: [REDACTED]") {
		t.Errorf("inspect did not show [REDACTED] markers:\n%s", inspOut)
	}
	if !strings.Contains(inspOut, "X-Trace: trace-42") || !strings.Contains(inspOut, ".sift/proxy/req-1.http") {
		t.Errorf("inspect missing expected metadata:\n%s", inspOut)
	}

	// Verify host-side request file is parseable by web_crawl's request_file parser and retains raw cookie.
	rawReqFile, err := os.ReadFile(filepath.Join(tool.h.root, ".sift", "proxy", "req-1.http"))
	if err != nil {
		t.Fatalf("reading req-1.http: %v", err)
	}
	parsed, err := parseWebCrawlRequest(rawReqFile)
	if err != nil {
		t.Fatalf("parseWebCrawlRequest(req-1.http): %v", err)
	}
	if !strings.Contains(parsed.cookie, "topsecretvalue123") {
		t.Errorf("host-side req-1.http missing original cookie")
	}

	// 5. Replay overrides path while preserving host-side Cookie without echoing it.
	replayOut, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"replay","id":1,"path":"/api/replayed"}`))
	if err != nil {
		t.Fatalf("replay failed: %v", err)
	}
	if !strings.Contains(replayOut, "/api/replayed") {
		t.Errorf("replay response missing new path:\n%s", replayOut)
	}
	if strings.Contains(replayOut, "topsecretvalue123") {
		t.Errorf("replay leaked secret cookie:\n%s", replayOut)
	}
	if len(seenCookies) != 2 || seenCookies[1] != "session=topsecretvalue123" || seenPaths[1] != "/api/replayed" {
		t.Errorf("backend saw cookies=%v paths=%v", seenCookies, seenPaths)
	}

	// 6. Status tracks refused out-of-scope count.
	statOut, _ := tool.Execute(t.Context(), json.RawMessage(`{"action":"status"}`))
	if !strings.Contains(statOut, "refused_out_of_scope: 1") {
		t.Errorf("status missing refused count:\n%s", statOut)
	}
}

func TestMITMProxyHTTPSConnectInspection(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("hello-over-mitm-tls"))
	}))
	defer backend.Close()

	bu, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	// Trust the test TLS server on the proxy's upstream leg.
	upstream := backend.Client().Transport.(*http.Transport).Clone()
	upstream.Proxy = nil
	tool := newTestMITMProxy(t, []string{bu.Hostname()}, upstream)

	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"start","target":"`+backend.URL+`"}`)); err != nil {
		t.Fatalf("start failed: %v", err)
	}

	caPEM, err := os.ReadFile(filepath.Join(tool.h.root, ".sift", "proxy", "ca.pem"))
	if err != nil {
		t.Fatalf("reading ca.pem: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse proxy CA PEM")
	}

	proxyURL, _ := url.Parse("http://" + tool.addr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	resp, err := client.Get(backend.URL + "/tls-check")
	if err != nil {
		t.Fatalf("HTTPS via MITM proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello-over-mitm-tls" {
		t.Fatalf("unexpected HTTPS response: %d %q", resp.StatusCode, string(body))
	}

	inspOut, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"inspect","id":1}`))
	if err != nil {
		t.Fatalf("inspect HTTPS exchange failed: %v", err)
	}
	if !strings.Contains(inspOut, "hello-over-mitm-tls") || !strings.Contains(inspOut, "/tls-check") {
		t.Fatalf("inspect missing decrypted HTTPS body:\n%s", inspOut)
	}
}

func TestMITMProxyRefusesUnscopedTargetWithoutApprover(t *testing.T) {
	tool := newTestMITMProxy(t, nil, nil)
	_, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"start","target":"https://outside.example.com"}`))
	if err == nil || !strings.Contains(err.Error(), "outside the scan scope") {
		t.Fatalf("expected scope refusal, got: %v", err)
	}
}

func TestMITMProxyEdgeCasesReplayHostBinaryFiltersAndConcurrency(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 0x02, 0x03})
		case "/created":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("created-ok"))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer backend.Close()

	bu, _ := url.Parse(backend.URL)
	tool := newTestMITMProxy(t, []string{bu.Hostname()}, nil)
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"start","target":"`+backend.URL+`"}`)); err != nil {
		t.Fatalf("start: %v", err)
	}
	proxyURL, _ := url.Parse("http://" + tool.addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Binary response preview should not dump raw NUL bytes.
	resp, err := client.Get(backend.URL + "/bin")
	if err != nil {
		t.Fatalf("GET /bin: %v", err)
	}
	resp.Body.Close()
	inspBin, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"inspect","id":1}`))
	if err != nil {
		t.Fatalf("inspect #1: %v", err)
	}
	if !strings.Contains(inspBin, "[binary 8 bytes]") {
		t.Errorf("expected binary placeholder, got:\n%s", inspBin)
	}

	// Replay must refuse changing the Host header to pivot out of scope.
	_, err = tool.Execute(t.Context(), json.RawMessage(`{"action":"replay","id":1,"headers":{"Host":"evil.example.com"}}`))
	if err == nil || !strings.Contains(err.Error(), "cannot change Host") {
		t.Fatalf("expected Host override refusal, got: %v", err)
	}

	// Concurrent POST + GET requests + filtered list.
	done := make(chan error, 4)
	for range 4 {
		go func() {
			r, err := client.Post(backend.URL+"/created", "text/plain", strings.NewReader("payload"))
			if err != nil {
				done <- err
				return
			}
			r.Body.Close()
			done <- nil
		}()
	}
	for range 4 {
		if err := <-done; err != nil {
			t.Fatalf("concurrent POST failed: %v", err)
		}
	}
	listPost, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"list","method":"POST","status":201}`))
	if err != nil {
		t.Fatalf("list POST 201: %v", err)
	}
	if !strings.Contains(listPost, "Captured exchanges (4 shown") {
		t.Errorf("expected 4 POST 201 exchanges, got:\n%s", listPost)
	}

	// Stop cleans up and reports stopped status.
	stopOut, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"stop"}`))
	if err != nil || !strings.Contains(stopOut, "MITM proxy stopped") {
		t.Fatalf("unexpected stop output: %v %s", err, stopOut)
	}
	statOut, _ := tool.Execute(t.Context(), json.RawMessage(`{"action":"status"}`))
	if !strings.Contains(statOut, "status: stopped") {
		t.Errorf("expected stopped status, got:\n%s", statOut)
	}
}

func TestMITMProxyTamperRulesAndExportRequestFile(t *testing.T) {
	type seenReq struct {
		path, trace, body string
	}
	seen := make(chan seenReq, 4)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen <- seenReq{path: r.URL.RequestURI(), trace: r.Header.Get("X-Trace"), body: string(b)}
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	tool := newTestMITMProxy(t, []string{bu.Hostname()}, nil)
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"start","target":"`+backend.URL+`"}`)); err != nil {
		t.Fatalf("start: %v", err)
	}
	rulesOut, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"rules","match":"user","replace":"admin"}`))
	if err != nil || !strings.Contains(rulesOut, "admin") {
		t.Fatalf("add rule: %v %s", err, rulesOut)
	}
	if _, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"rules","match":"trace-low","replace":"trace-high"}`)); err != nil {
		t.Fatalf("add header rule: %v", err)
	}
	proxyURL, _ := url.Parse("http://" + tool.addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, _ := http.NewRequest("POST", backend.URL+"/api?role=user", strings.NewReader(`{"role":"user"}`))
	req.Header.Set("X-Trace", "trace-low")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied request: %v", err)
	}
	resp.Body.Close()
	got := <-seen
	if got.path != "/api?role=admin" || got.trace != "trace-high" || got.body != `{"role":"admin"}` {
		t.Fatalf("outbound request was not rewritten: %+v", got)
	}
	listOut, _ := tool.Execute(t.Context(), json.RawMessage(`{"action":"rules"}`))
	if !strings.Contains(listOut, "user") || !strings.Contains(listOut, "trace-low") {
		t.Errorf("rules list:\n%s", listOut)
	}
	clearOut, _ := tool.Execute(t.Context(), json.RawMessage(`{"action":"rules","clear":true}`))
	if !strings.Contains(clearOut, "cleared") {
		t.Errorf("clear output:\n%s", clearOut)
	}
	exportOut, err := tool.Execute(t.Context(), json.RawMessage(`{"action":"export","id":1}`))
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if !strings.Contains(exportOut, ".sift/requests/export-1.http") || strings.Contains(exportOut, "role=admin") {
		t.Errorf("export output unexpected:\n%s", exportOut)
	}
	raw, err := os.ReadFile(filepath.Join(tool.h.root, ".sift", "requests", "export-1.http"))
	if err != nil {
		t.Fatalf("reading exported request: %v", err)
	}
	if _, err := parseHTTPRequestFile(raw); err != nil {
		t.Fatalf("exported request unparsable: %v", err)
	}
}
