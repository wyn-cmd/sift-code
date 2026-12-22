package sift

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	// ErrMITMProxyApprovalRequired: the target is outside scope and no person is attached to approve it.
	ErrMITMProxyApprovalRequired = errors.New("target is outside the scan scope and no approver is attached")
	// ErrMITMProxyDenied: the user declined proxying this target.
	ErrMITMProxyDenied = errors.New("the user declined proxying this target")
)

const (
	mitmHistoryCap    = 500
	mitmBodyPreview   = 16 << 10 // 16 KiB preview kept for model inspection
	mitmBodyReadCap   = 2 << 20  // 2 MiB max buffered per request/response
	mitmListDefault   = 40
	mitmListMax       = 200
	mitmReplayTimeout = 30 * time.Second
)

type mitmExchange struct {
	ID          int                 `json:"id"`
	Time        string              `json:"time"`
	Scheme      string              `json:"scheme"`
	Method      string              `json:"method"`
	Host        string              `json:"host"`
	URL         string              `json:"url"`
	Status      int                 `json:"status"`
	Mime        string              `json:"mime,omitempty"`
	ReqBytes    int64               `json:"req_bytes"`
	RespBytes   int64               `json:"resp_bytes"`
	Millis      int64               `json:"millis"`
	ReqHeaders  map[string][]string `json:"req_headers,omitempty"`
	RespHeaders map[string][]string `json:"resp_headers,omitempty"`
	ReqBody     string              `json:"req_body,omitempty"`
	RespBody    string              `json:"resp_body,omitempty"`
	ReqFile     string              `json:"req_file,omitempty"`
	Error       string              `json:"error,omitempty"`
}

type mitmTamperRule struct {
	Match   string `json:"match"`
	Replace string `json:"replace"`
}

type mitmProxyTool struct {
	h        scannerHost
	ep       WebCrawlEndpoint
	now      func() time.Time
	resolve  func(context.Context, string) ([]net.IP, error)
	upstream *http.Transport // optional override for tests (e.g. local TLS test server)

	mu          sync.Mutex
	running     bool
	ln          net.Listener
	srv         *http.Server
	addr        string
	ca          *mitmCA
	caPath      string
	allowed     map[string]bool
	releases    []func()
	nextID      int
	history     []mitmExchange
	refused     int
	tamperRules []mitmTamperRule
}

func newMITMProxyTool(h scannerHost, ep WebCrawlEndpoint) *mitmProxyTool {
	return &mitmProxyTool{
		h:       h,
		ep:      ep,
		now:     time.Now,
		resolve: resolveScanTarget,
		allowed: make(map[string]bool),
	}
}

func (t *mitmProxyTool) Name() string { return "mitm_proxy" }

func (t *mitmProxyTool) Description() string {
	return "Scoped loopback HTTP/HTTPS MITM proxy (127.0.0.1): start/status/list/inspect/replay/rules/export/stop. Writes .sift/proxy/ca.pem & req-<id>.http; redacts sensitive headers. rules adds session match/replace tamper rules for outbound requests; export copies an exchange's request file to .sift/requests/."
}

func (t *mitmProxyTool) ReadOnly() bool { return false }

func (t *mitmProxyTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","required":["action"],"properties":{"action":{"type":"string","enum":["start","status","list","inspect","replay","rules","export","stop"]},"target":{"type":"string"},"port":{"type":"integer"},"id":{"type":"integer"},"host":{"type":"string"},"method":{"type":"string"},"path_contains":{"type":"string"},"status":{"type":"integer"},"limit":{"type":"integer"},"path":{"type":"string"},"headers":{"type":"object","additionalProperties":{"type":"string"}},"body":{"type":"string"},"match":{"type":"string"},"replace":{"type":"string"},"clear":{"type":"boolean"}}}`)
}

type mitmProxyArgs struct {
	Action       string            `json:"action"`
	Target       string            `json:"target"`
	Port         int               `json:"port"`
	ID           int               `json:"id"`
	Host         string            `json:"host"`
	Method       string            `json:"method"`
	PathContains string            `json:"path_contains"`
	Status       int               `json:"status"`
	Limit        int               `json:"limit"`
	Path         string            `json:"path"`
	Headers      map[string]string `json:"headers"`
	Body         *string           `json:"body"`
	Match        string            `json:"match"`
	Replace      string            `json:"replace"`
	Clear        bool              `json:"clear"`
}

func (t *mitmProxyTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a mitmProxyArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("mitm_proxy: invalid args: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "start":
		return t.start(ctx, a)
	case "status":
		return t.status(), nil
	case "list":
		return t.list(a), nil
	case "inspect":
		return t.inspect(a.ID)
	case "replay":
		return t.replay(ctx, a)
	case "rules":
		return t.rules(a)
	case "export":
		return t.exportRequest(ctx, a)
	case "stop":
		return t.stop(), nil
	default:
		return "", fmt.Errorf("mitm_proxy: unknown action %q (want start, status, list, inspect, replay, rules, export, stop)", a.Action)
	}
}

func (t *mitmProxyTool) rules(a mitmProxyArgs) (string, error) {
	if a.Clear {
		t.mu.Lock()
		t.tamperRules = nil
		t.mu.Unlock()
		return "MITM tamper rules cleared.\n", nil
	}
	match := a.Match
	if match != "" {
		if len(match) > 200 || len(a.Replace) > 500 || strings.ContainsAny(match, "\x00") || strings.ContainsAny(a.Replace, "\x00") {
			return "", fmt.Errorf("%w: tamper rule is too long or contains NUL", ErrScanRejected)
		}
		t.mu.Lock()
		if len(t.tamperRules) >= 32 {
			t.mu.Unlock()
			return "", fmt.Errorf("%w: at most 32 tamper rules", ErrScanRejected)
		}
		t.tamperRules = append(t.tamperRules, mitmTamperRule{Match: match, Replace: a.Replace})
		idx := len(t.tamperRules)
		t.mu.Unlock()
		return fmt.Sprintf("Added tamper rule #%d: match=%q replace=%q\n%s", idx, match, a.Replace, t.rulesSummary()), nil
	}
	return t.rulesSummary(), nil
}

func (t *mitmProxyTool) rulesSummary() string {
	t.mu.Lock()
	rules := slices.Clone(t.tamperRules)
	t.mu.Unlock()
	if len(rules) == 0 {
		return "MITM tamper rules: none\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "MITM tamper rules (%d):\n", len(rules))
	for i, r := range rules {
		fmt.Fprintf(&b, "#%d match=%q replace=%q\n", i+1, r.Match, r.Replace)
	}
	return b.String()
}

func (t *mitmProxyTool) exportRequest(ctx context.Context, a mitmProxyArgs) (string, error) {
	if a.ID <= 0 {
		return "", fmt.Errorf("mitm_proxy: export requires id > 0")
	}
	orig, ok := t.findExchange(a.ID)
	if !ok {
		return "", fmt.Errorf("mitm_proxy: exchange #%d not found", a.ID)
	}
	raw, err := os.ReadFile(filepath.Join(t.h.root, orig.ReqFile))
	if err != nil {
		return "", fmt.Errorf("mitm_proxy: reading host-side request file: %w", err)
	}
	rel := filepath.ToSlash(filepath.Join(".sift", "requests", fmt.Sprintf("export-%d.http", orig.ID)))
	abs := filepath.Join(t.h.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return "", fmt.Errorf("mitm_proxy: %w", err)
	}
	if err := os.WriteFile(abs, raw, 0o600); err != nil {
		return "", fmt.Errorf("mitm_proxy: %w", err)
	}
	t.h.ledger().artifactFor(ctx, "mitm_proxy", orig.Host, rel, raw)
	return fmt.Sprintf("exported exchange #%d -> %s (0600; host=%s method=%s; sensitive values stay in the file)\n", orig.ID, rel, orig.Host, orig.Method), nil
}

func normalizeProxyTargetHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: target is required for mitm_proxy start", ErrScanRejected)
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("%w: invalid target URL %q", ErrScanRejected, raw)
		}
		return strings.ToLower(u.Hostname()), nil
	}
	if h, _, err := net.SplitHostPort(raw); err == nil && h != "" {
		return strings.ToLower(h), nil
	}
	if strings.ContainsAny(raw, "/ \t\r\n") {
		return "", fmt.Errorf("%w: invalid target host %q", ErrScanRejected, raw)
	}
	return strings.ToLower(raw), nil
}

func (t *mitmProxyTool) start(ctx context.Context, a mitmProxyArgs) (string, error) {
	host, err := normalizeProxyTargetHost(a.Target)
	if err != nil {
		return "", err
	}
	if a.Port < 0 || a.Port > 65535 {
		return "", fmt.Errorf("%w: port must be 0..65535", ErrScanRejected)
	}
	ips, err := t.resolve(ctx, host)
	if err != nil {
		// Allow literal IPs directly even if resolver is stubbed.
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			return "", fmt.Errorf("mitm_proxy: resolving %s: %w", host, err)
		}
	}
	var scope []string
	if t.ep.Scope != nil {
		scope = t.ep.Scope()
	}
	rate := t.ep.RateLimit
	if rate <= 0 {
		rate = 10
	}
	release, err := authoriseScan(ctx, scanAuth{
		scanner: "mitm_proxy", cli: "zap",
		required: ErrMITMProxyApprovalRequired, denied: ErrMITMProxyDenied,
		h: t.h, action: "start scoped MITM proxy",
	}, scope, rate, host, ips, "mitm-proxy")
	if err != nil {
		return "", err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.allowed[host] = true
	t.releases = append(t.releases, release)

	if t.running {
		return t.statusLocked(fmt.Sprintf("Added approved host %s to running MITM proxy.", host)), nil
	}

	proxyDir := filepath.Join(t.h.root, ".sift", "proxy")
	if err := os.MkdirAll(proxyDir, 0o700); err != nil {
		return "", fmt.Errorf("mitm_proxy: creating .sift/proxy: %w", err)
	}
	if t.ca == nil {
		ca, err := newMITMCA()
		if err != nil {
			return "", fmt.Errorf("mitm_proxy: generating session CA: %w", err)
		}
		t.ca = ca
	}
	caAbs := filepath.Join(proxyDir, "ca.pem")
	if err := os.WriteFile(caAbs, t.ca.pemCert, 0o644); err != nil {
		return "", fmt.Errorf("mitm_proxy: writing CA cert: %w", err)
	}
	t.caPath = filepath.ToSlash(filepath.Join(".sift", "proxy", "ca.pem"))

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", a.Port))
	if err != nil {
		return "", fmt.Errorf("mitm_proxy: listen on 127.0.0.1:%d: %w", a.Port, err)
	}
	t.ln = ln
	t.addr = ln.Addr().String()
	t.srv = &http.Server{
		Handler:           http.HandlerFunc(t.handleProxyRequest),
		ReadHeaderTimeout: 15 * time.Second,
	}
	t.running = true
	go func(s *http.Server, l net.Listener) {
		_ = s.Serve(l)
	}(t.srv, ln)

	return t.statusLocked("Started scoped loopback MITM proxy."), nil
}

func (t *mitmProxyTool) stop() string {
	t.mu.Lock()
	srv := t.srv
	releases := t.releases
	wasRunning := t.running
	t.running = false
	t.srv = nil
	t.ln = nil
	t.releases = nil
	t.allowed = make(map[string]bool)
	count := len(t.history)
	t.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	for _, rel := range releases {
		if rel != nil {
			rel()
		}
	}
	if !wasRunning {
		return fmt.Sprintf("MITM proxy is not running (%d captured exchanges remain in .sift/proxy/).", count)
	}
	return fmt.Sprintf("MITM proxy stopped. %d captured exchanges remain in .sift/proxy/.", count)
}

func (t *mitmProxyTool) status() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statusLocked("")
}

func (t *mitmProxyTool) statusLocked(banner string) string {
	var b strings.Builder
	if banner != "" {
		b.WriteString(banner + "\n")
	}
	if !t.running {
		fmt.Fprintf(&b, "status: stopped\ncaptured: %d\nrefused_out_of_scope: %d\n", len(t.history), t.refused)
		return b.String()
	}
	hosts := make([]string, 0, len(t.allowed))
	for h := range t.allowed {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	fmt.Fprintf(&b, "status: running\nlisten_addr: %s\nca_cert: %s\napproved_hosts: %s\ncaptured: %d\nrefused_out_of_scope: %d\n",
		t.addr, t.caPath, strings.Join(hosts, ", "), len(t.history), t.refused)
	fmt.Fprintf(&b, "usage: HTTP_PROXY=http://%s HTTPS_PROXY=http://%s curl --cacert %s https://<approved-host>/\n",
		t.addr, t.addr, t.caPath)
	return b.String()
}

func (t *mitmProxyTool) isHostAllowed(hostport string) (string, bool) {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSpace(host))
	t.mu.Lock()
	defer t.mu.Unlock()
	return host, t.allowed[host]
}

func (t *mitmProxyTool) recordRefused() {
	t.mu.Lock()
	t.refused++
	t.mu.Unlock()
}

func (t *mitmProxyTool) handleProxyRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		t.handleConnect(w, r)
		return
	}
	targetHost := r.URL.Host
	if targetHost == "" {
		targetHost = r.Host
	}
	if _, ok := t.isHostAllowed(targetHost); !ok {
		t.recordRefused()
		http.Error(w, "refused by sift-code scope proxy: host not approved", http.StatusForbidden)
		return
	}
	scheme := r.URL.Scheme
	if scheme == "" {
		scheme = "http"
	}
	t.forwardAndRecord(w, r, scheme, targetHost)
}

func (t *mitmProxyTool) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, ok := t.isHostAllowed(r.Host)
	if !ok {
		t.recordRefused()
		http.Error(w, "refused by sift-code scope proxy: host not approved", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	leaf, err := t.ca.leafFor(host)
	if err != nil {
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		targetHost := req.Host
		if targetHost == "" {
			targetHost = r.Host
		}
		if _, ok := t.isHostAllowed(targetHost); !ok {
			t.recordRefused()
			_, _ = tlsConn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 45\r\nConnection: close\r\n\r\nrefused by sift-code scope proxy: out of scope"))
			return
		}
		resp, ex := t.roundTripAndRecord(req, "https", targetHost)
		if resp == nil {
			msg := "upstream error: " + ex.Error
			_, _ = fmt.Fprintf(tlsConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
			return
		}
		_ = resp.Write(tlsConn)
		resp.Body.Close()
		if req.Close || resp.Close {
			return
		}
	}
}

func (t *mitmProxyTool) forwardAndRecord(w http.ResponseWriter, r *http.Request, scheme, targetHost string) {
	resp, ex := t.roundTripAndRecord(r, scheme, targetHost)
	if resp == nil {
		http.Error(w, "upstream error: "+ex.Error, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (t *mitmProxyTool) transport() *http.Transport {
	if t.upstream != nil {
		return t.upstream
	}
	return &http.Transport{
		Proxy:                 nil, // direct to approved target; never loop through system proxy
		ResponseHeaderTimeout: 20 * time.Second,
	}
}

func (t *mitmProxyTool) roundTripAndRecord(r *http.Request, scheme, targetHost string) (*http.Response, mitmExchange) {
	start := t.now()
	var reqBody []byte
	if r.Body != nil {
		reqBody, _ = io.ReadAll(io.LimitReader(r.Body, mitmBodyReadCap))
		r.Body.Close()
	}

	reqURI := r.URL.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	t.mu.Lock()
	rules := slices.Clone(t.tamperRules)
	t.mu.Unlock()
	for _, rule := range rules {
		if rule.Match == "" {
			continue
		}
		reqURI = strings.ReplaceAll(reqURI, rule.Match, rule.Replace)
		reqBody = bytes.ReplaceAll(reqBody, []byte(rule.Match), []byte(rule.Replace))
	}
	fullURL := fmt.Sprintf("%s://%s%s", scheme, targetHost, reqURI)

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, fullURL, bytes.NewReader(reqBody))
	if err != nil {
		ex := mitmExchange{
			Time: start.UTC().Format(time.RFC3339), Scheme: scheme, Method: r.Method,
			Host: targetHost, URL: fullURL, Error: err.Error(),
		}
		t.saveExchange(ex, r.Method, reqURI, targetHost, r.Header, reqBody)
		return nil, ex
	}
	copyHeadersForUpstream(outReq.Header, r.Header)
	for _, rule := range rules {
		if rule.Match == "" {
			continue
		}
		for k, vals := range outReq.Header {
			for i, v := range vals {
				vals[i] = strings.ReplaceAll(v, rule.Match, rule.Replace)
			}
			outReq.Header[k] = vals
		}
	}
	outReq.Host = targetHost

	resp, err := t.transport().RoundTrip(outReq)
	millis := t.now().Sub(start).Milliseconds()
	if err != nil {
		ex := mitmExchange{
			Time: start.UTC().Format(time.RFC3339), Scheme: scheme, Method: r.Method,
			Host: targetHost, URL: fullURL, Millis: millis,
			ReqBytes: int64(len(reqBody)), ReqHeaders: redactHTTPHeaders(r.Header),
			ReqBody: previewBody(reqBody), Error: err.Error(),
		}
		t.saveExchange(ex, r.Method, reqURI, targetHost, r.Header, reqBody)
		return nil, ex
	}

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, mitmBodyReadCap))
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(respBody))
	resp.ContentLength = int64(len(respBody))
	resp.Header.Del("Transfer-Encoding")

	ex := mitmExchange{
		Time:        start.UTC().Format(time.RFC3339),
		Scheme:      scheme,
		Method:      r.Method,
		Host:        targetHost,
		URL:         fullURL,
		Status:      resp.StatusCode,
		Mime:        resp.Header.Get("Content-Type"),
		ReqBytes:    int64(len(reqBody)),
		RespBytes:   int64(len(respBody)),
		Millis:      millis,
		ReqHeaders:  redactHTTPHeaders(r.Header),
		RespHeaders: redactHTTPHeaders(resp.Header),
		ReqBody:     previewBody(reqBody),
		RespBody:    previewBody(respBody),
	}
	ex = t.saveExchange(ex, r.Method, reqURI, targetHost, r.Header, reqBody)
	return resp, ex
}

func (t *mitmProxyTool) saveExchange(ex mitmExchange, method, reqURI, host string, rawHeaders http.Header, rawBody []byte) mitmExchange {
	t.mu.Lock()
	t.nextID++
	ex.ID = t.nextID
	relReq := filepath.ToSlash(filepath.Join(".sift", "proxy", fmt.Sprintf("req-%d.http", ex.ID)))
	ex.ReqFile = relReq
	t.history = append(t.history, ex)
	if len(t.history) > mitmHistoryCap {
		t.history = t.history[len(t.history)-mitmHistoryCap:]
	}
	t.mu.Unlock()

	proxyDir := filepath.Join(t.h.root, ".sift", "proxy")
	_ = os.MkdirAll(proxyDir, 0o700)
	// Save raw request host-side with 0600 permissions for web_crawl / sqli_check / replay.
	_ = os.WriteFile(filepath.Join(t.h.root, relReq), formatRawHTTPRequest(method, reqURI, host, rawHeaders, rawBody), 0o600)
	// Append redacted metadata entry to history.jsonl.
	if line, err := json.Marshal(ex); err == nil {
		if f, err := os.OpenFile(filepath.Join(proxyDir, "history.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
	}
	return ex
}

func (t *mitmProxyTool) list(a mitmProxyArgs) string {
	limit := a.Limit
	if limit <= 0 {
		limit = mitmListDefault
	}
	if limit > mitmListMax {
		limit = mitmListMax
	}
	hostFilter := strings.ToLower(strings.TrimSpace(a.Host))
	methodFilter := strings.ToUpper(strings.TrimSpace(a.Method))
	pathFilter := strings.ToLower(strings.TrimSpace(a.PathContains))

	t.mu.Lock()
	items := slices.Clone(t.history)
	t.mu.Unlock()

	var matched []mitmExchange
	for i := len(items) - 1; i >= 0 && len(matched) < limit; i-- {
		ex := items[i]
		if hostFilter != "" && !strings.Contains(strings.ToLower(ex.Host), hostFilter) {
			continue
		}
		if methodFilter != "" && strings.ToUpper(ex.Method) != methodFilter {
			continue
		}
		if pathFilter != "" && !strings.Contains(strings.ToLower(ex.URL), pathFilter) {
			continue
		}
		if a.Status > 0 && ex.Status != a.Status {
			continue
		}
		matched = append(matched, ex)
	}
	if len(matched) == 0 {
		return "No matching exchanges captured."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Captured exchanges (%d shown, newest first):\n", len(matched))
	for _, ex := range matched {
		status := fmt.Sprintf("%d", ex.Status)
		if ex.Error != "" {
			status = "ERR"
		}
		fmt.Fprintf(&b, "#%d %s %s %s (%s, %dB, %dms)\n",
			ex.ID, ex.Method, status, ex.URL, ex.Mime, ex.RespBytes, ex.Millis)
	}
	return b.String()
}

func (t *mitmProxyTool) findExchange(id int) (mitmExchange, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, ex := range t.history {
		if ex.ID == id {
			return ex, true
		}
	}
	return mitmExchange{}, false
}

func (t *mitmProxyTool) inspect(id int) (string, error) {
	if id <= 0 {
		return "", fmt.Errorf("mitm_proxy: inspect requires id > 0")
	}
	ex, ok := t.findExchange(id)
	if !ok {
		return "", fmt.Errorf("mitm_proxy: exchange #%d not found", id)
	}
	return formatExchangeReport(ex), nil
}

func (t *mitmProxyTool) replay(ctx context.Context, a mitmProxyArgs) (string, error) {
	if a.ID <= 0 {
		return "", fmt.Errorf("mitm_proxy: replay requires id > 0")
	}
	orig, ok := t.findExchange(a.ID)
	if !ok {
		return "", fmt.Errorf("mitm_proxy: exchange #%d not found", a.ID)
	}
	if _, allowed := t.isHostAllowed(orig.Host); !allowed {
		return "", fmt.Errorf("%w: host %s is not approved in the active MITM proxy session", ErrScanRejected, orig.Host)
	}
	rawBytes, err := os.ReadFile(filepath.Join(t.h.root, orig.ReqFile))
	if err != nil {
		return "", fmt.Errorf("mitm_proxy: reading host-side request file: %w", err)
	}
	parsedReq, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(rawBytes)))
	if err != nil {
		return "", fmt.Errorf("mitm_proxy: parsing saved request: %w", err)
	}
	defer parsedReq.Body.Close()

	method := parsedReq.Method
	if strings.TrimSpace(a.Method) != "" {
		method = strings.ToUpper(strings.TrimSpace(a.Method))
	}
	reqURI := parsedReq.URL.RequestURI()
	if strings.TrimSpace(a.Path) != "" {
		reqURI = strings.TrimSpace(a.Path)
		if !strings.HasPrefix(reqURI, "/") {
			reqURI = "/" + reqURI
		}
	}
	var bodyBytes []byte
	if a.Body != nil {
		bodyBytes = []byte(*a.Body)
	} else {
		bodyBytes, _ = io.ReadAll(io.LimitReader(parsedReq.Body, mitmBodyReadCap))
	}

	headers := parsedReq.Header.Clone()
	for k, v := range a.Headers {
		if strings.EqualFold(k, "Host") {
			return "", fmt.Errorf("%w: replay cannot change Host header (start proxy for the new target instead)", ErrScanRejected)
		}
		if v == "" {
			headers.Del(k)
		} else {
			headers.Set(k, v)
		}
	}

	rctx, cancel := context.WithTimeout(ctx, mitmReplayTimeout)
	defer cancel()
	replayReq, err := http.NewRequestWithContext(rctx, method, fmt.Sprintf("%s://%s%s", orig.Scheme, orig.Host, reqURI), bytes.NewReader(bodyBytes))
	if err != nil {
		return "", fmt.Errorf("mitm_proxy: building replay request: %w", err)
	}
	replayReq.Header = headers
	replayReq.Host = orig.Host

	resp, ex := t.roundTripAndRecord(replayReq, orig.Scheme, orig.Host)
	if resp != nil {
		resp.Body.Close()
	}
	return "Replayed exchange #" + fmt.Sprintf("%d", orig.ID) + " ->\n" + formatExchangeReport(ex), nil
}
