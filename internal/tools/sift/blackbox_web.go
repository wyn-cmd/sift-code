package sift

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	blackboxStateRel      = ".sift/blackbox/state.json"
	blackboxScopeRel      = ".sift/blackbox/scope"
	blackboxBodyLimit     = 512 << 10
	blackboxPreviewLimit  = 4000
	blackboxMaxProbes     = 80
	blackboxMaxEndpoints  = 500
	blackboxMaxTested     = 4000
	blackboxMaxClasses    = 400
	blackboxMaxNotes      = 200
	blackboxRequestTimout = 12 * time.Second
)

// ErrBlackboxScope: no black-box scope is configured, so no request is sent.
var ErrBlackboxScope = errors.New("blackbox_web: no scope configured; add allowed hosts to .sift/blackbox/scope")

type blackboxWebTool struct{ root string }

func newBlackboxWebTool(root string) *blackboxWebTool { return &blackboxWebTool{root: root} }

func (*blackboxWebTool) Name() string   { return "blackbox_web" }
func (*blackboxWebTool) ReadOnly() bool { return false }

func (*blackboxWebTool) Description() string {
	return "Stateful black-box web recon against hosts listed in .sift/blackbox/scope. Actions: crawl (inventory links, scripts, forms, params, framework hints), request (one HTTP probe), path_matrix (bounded canonicalization/traversal matrix grouped by distinct response), auth_matrix (method, header and cookie boundary probes against a protected path), inject_matrix (canary probes for reflection/XSS context, SSTI arithmetic, CRLF and command injection), redirect_matrix (open-redirect parameter sweep), idor_matrix (two-identity object-access comparison using request_file and second_request_file), openapi (import an OpenAPI/Swagger JSON or YAML spec into the endpoint journal), import (convert a workspace raw HTTP request or HAR file into a .sift/requests request file; secrets are redacted from output), note (record hypothesis/deadend/finding), status (coverage journal and untested dimensions). Records tested requests under .sift/blackbox/state.json so repeated probes are skipped, and refuses any host outside scope or redirect target."
}

func (*blackboxWebTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["crawl", "request", "path_matrix", "auth_matrix", "inject_matrix", "redirect_matrix", "idor_matrix", "openapi", "import", "note", "status"] },
    "url": { "type": "string", "description": "Target URL for crawl/request/path_matrix/auth_matrix/inject_matrix/redirect_matrix/idor_matrix." },
    "request_file": { "type": "string", "description": "Workspace-relative raw HTTP request file (method, path, Host, Cookie/Authorization, body) for matrix actions or idor_matrix identity A." },
    "second_request_file": { "type": "string", "description": "Second identity's request file for idor_matrix." },
    "path": { "type": "string", "description": "Workspace-relative file for openapi (spec) or import (raw HTTP or HAR)." },
    "har_index": { "type": "integer", "description": "HAR entry index for action=import (default 0)." },
    "method": { "type": "string", "description": "HTTP method (default GET)." },
    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Request headers." },
    "cookies": { "type": "string", "description": "Raw Cookie header value." },
    "body": { "type": "string", "description": "Optional request body." },
    "body_type": { "type": "string", "enum": ["json", "form", "text"], "description": "Body content type (default text)." },
    "param": { "type": "string", "description": "Query parameter to mutate (default path for path_matrix, first query param or q/id for matrices)." },
    "target_file": { "type": "string", "description": "File path used by path_matrix variants (default /etc/passwd)." },
    "variants": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit payload or ID values for a matrix." },
    "cookie_value": { "type": "string", "description": "Value to try across common cookie names in auth_matrix." },
    "max_pages": { "type": "integer", "description": "crawl page cap (default 5, max 20)." },
    "max_probes": { "type": "integer", "description": "Matrix probe cap (default 40, max 80)." },
    "kind": { "type": "string", "enum": ["hypothesis", "deadend", "finding", "observation", "note"] },
    "summary": { "type": "string", "description": "Note text for action=note." }
  }
}`)
}

type blackboxEndpoint struct {
	Methods   []string `json:"methods,omitempty"`
	Params    []string `json:"params,omitempty"`
	Framework string   `json:"framework,omitempty"`
	Source    string   `json:"source,omitempty"`
}

type blackboxClass struct {
	Status    int    `json:"status"`
	Length    int    `json:"length"`
	Hash      string `json:"hash"`
	SampleURL string `json:"sample_url"`
	Count     int    `json:"count"`
}

type blackboxNote struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
}

type blackboxState struct {
	Version        int                          `json:"version"`
	Requests       int                          `json:"requests"`
	Endpoints      map[string]*blackboxEndpoint `json:"endpoints"`
	Tested         map[string]string            `json:"tested"`
	Classes        map[string]blackboxClass     `json:"classes"`
	Notes          []blackboxNote               `json:"notes"`
	PathRuns       int                          `json:"path_runs"`
	AuthRuns       int                          `json:"auth_runs"`
	PathProbes     int                          `json:"path_probes"`
	AuthProbes     int                          `json:"auth_probes"`
	InjectRuns     int                          `json:"inject_runs"`
	InjectProbes   int                          `json:"inject_probes"`
	RedirectRuns   int                          `json:"redirect_runs"`
	RedirectProbes int                          `json:"redirect_probes"`
	IDORRuns       int                          `json:"idor_runs"`
	IDORProbes     int                          `json:"idor_probes"`
}

type blackboxArgs struct {
	Action            string            `json:"action"`
	URL               string            `json:"url"`
	RequestFile       string            `json:"request_file"`
	SecondRequestFile string            `json:"second_request_file"`
	Path              string            `json:"path"`
	HarIndex          int               `json:"har_index"`
	Method            string            `json:"method"`
	Headers           map[string]string `json:"headers"`
	Cookies           string            `json:"cookies"`
	Body              string            `json:"body"`
	BodyType          string            `json:"body_type"`
	Param             string            `json:"param"`
	TargetFile        string            `json:"target_file"`
	Variants          []string          `json:"variants"`
	CookieValue       string            `json:"cookie_value"`
	MaxPages          int               `json:"max_pages"`
	MaxProbes         int               `json:"max_probes"`
	Kind              string            `json:"kind"`
	Summary           string            `json:"summary"`
}

type blackboxResponse struct {
	Method   string
	URL      string
	Status   int
	Length   int
	Hash     string
	Headers  map[string]string
	Body     []byte
	Location string
}

func (r blackboxResponse) sig() string { return fmt.Sprintf("%d:%d:%s", r.Status, r.Length, r.Hash) }

func (r blackboxResponse) preview() string {
	s := strings.ToValidUTF8(string(r.Body), "")
	lines := strings.Split(s, "\n")
	if len(lines) > 40 {
		lines = lines[:40]
	}
	s = strings.Join(lines, "\n")
	if len(s) > blackboxPreviewLimit {
		s = s[:blackboxPreviewLimit] + "\n...[truncated]..."
	}
	return strings.TrimSpace(s)
}

func (t *blackboxWebTool) statePath() string {
	return filepath.Join(t.root, filepath.FromSlash(blackboxStateRel))
}

func (t *blackboxWebTool) loadState() *blackboxState {
	st := &blackboxState{Version: 1}
	if raw, err := os.ReadFile(t.statePath()); err == nil {
		_ = json.Unmarshal(raw, st)
	}
	if st.Endpoints == nil {
		st.Endpoints = map[string]*blackboxEndpoint{}
	}
	if st.Tested == nil {
		st.Tested = map[string]string{}
	}
	if st.Classes == nil {
		st.Classes = map[string]blackboxClass{}
	}
	return st
}

func (t *blackboxWebTool) saveState(st *blackboxState) error {
	dir := filepath.Dir(t.statePath())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := t.statePath() + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, t.statePath())
}

func blackboxScope(root string) []string {
	var out []string
	add := func(raw string) {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\t' }) {
			if s := normalizeScopeHost(part); s != "" {
				out = append(out, s)
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(blackboxScopeRel))); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			add(line)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func normalizeScopeHost(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			raw = u.Host
		}
	}
	raw = strings.Trim(raw, "[]")
	if h, _, ok := netSplitHostPort(raw); ok {
		raw = h
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	return strings.TrimSpace(raw)
}

func netSplitHostPort(raw string) (string, string, bool) {
	if !strings.Contains(raw, ":") {
		return raw, "", false
	}
	host, port, ok := strings.Cut(raw, ":")
	return host, port, ok
}

func blackboxHostAllowed(scope []string, u *url.URL) bool {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := normalizeScopeHost(u.Host)
	if host == "" {
		return false
	}
	return slices.Contains(scope, host)
}

func (t *blackboxWebTool) client(scope []string) *http.Client {
	return &http.Client{
		Timeout: blackboxRequestTimout,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if !blackboxHostAllowed(scope, req.URL) {
				return fmt.Errorf("%w: redirect to out-of-scope host %s", ErrBlackboxScope, req.URL.Host)
			}
			return http.ErrUseLastResponse
		},
	}
}

func (t *blackboxWebTool) do(ctx context.Context, client *http.Client, scope []string, method, target string, headers map[string]string, cookies, body, bodyType string) (blackboxResponse, error) {
	u, err := url.Parse(target)
	if err != nil {
		return blackboxResponse{}, fmt.Errorf("bad url: %w", err)
	}
	if !blackboxHostAllowed(scope, u) {
		return blackboxResponse{}, fmt.Errorf("%w: host %q is outside scope %v", ErrBlackboxScope, u.Host, scope)
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return blackboxResponse{}, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	switch strings.ToLower(bodyType) {
	case "json":
		if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}
	case "form":
		if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	default:
		if body != "" && req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "text/plain")
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "sift-blackbox/1.0")
	}
	resp, err := client.Do(req)
	if err != nil {
		return blackboxResponse{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, blackboxBodyLimit+1))
	if err != nil {
		return blackboxResponse{}, err
	}
	if len(data) > blackboxBodyLimit {
		data = data[:blackboxBodyLimit]
	}
	sum := sha256.Sum256(data)
	out := blackboxResponse{
		Method: method, URL: target, Status: resp.StatusCode, Length: len(data),
		Hash: hex.EncodeToString(sum[:6]), Body: data,
		Headers: map[string]string{}, Location: resp.Header.Get("Location"),
	}
	for _, name := range []string{"server", "content-type", "location", "allow", "www-authenticate", "set-cookie", "x-sift-probe"} {
		if v := resp.Header.Get(name); v != "" {
			out.Headers[name] = v
		}
	}
	return out, nil
}

func blackboxHeaderKey(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, strings.ToLower(k))
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		for hk, hv := range headers {
			if strings.ToLower(hk) == k {
				parts = append(parts, k+"="+hv)
				break
			}
		}
	}
	return strings.Join(parts, ";")
}

func requestKey(method, target, cookies, body string, headers map[string]string) string {
	sum := sha256.Sum256([]byte(method + "\x00" + target + "\x00" + cookies + "\x00" + body + "\x00" + blackboxHeaderKey(headers)))
	return hex.EncodeToString(sum[:8])
}

func (t *blackboxWebTool) record(st *blackboxState, res blackboxResponse, headers map[string]string, cookies, body string) (string, bool) {
	st.Requests++
	key := requestKey(res.Method, res.URL, cookies, body, headers)
	_, seen := st.Tested[key]
	if len(st.Tested) < blackboxMaxTested {
		st.Tested[key] = res.sig()
	}
	class, ok := st.Classes[res.sig()]
	if !ok && len(st.Classes) < blackboxMaxClasses {
		class = blackboxClass{Status: res.Status, Length: res.Length, Hash: res.Hash, SampleURL: res.URL}
	}
	class.Count++
	class.SampleURL = res.URL
	st.Classes[res.sig()] = class
	return res.sig(), seen
}

func (t *blackboxWebTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a blackboxArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("blackbox_web: invalid args: %w", err)
	}
	scope := blackboxScope(t.root)
	st := t.loadState()
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "status" {
		return t.renderStatus(st), nil
	}
	if action == "note" {
		return t.execNote(st, a)
	}
	if action == "import" {
		return t.execImport(ctx, a)
	}
	if action == "openapi" {
		return t.execOpenAPI(a)
	}
	if len(scope) == 0 {
		return "", ErrBlackboxScope
	}
	needsURL := action == "crawl" || action == "request" || action == "path_matrix" || action == "auth_matrix"
	if needsURL && strings.TrimSpace(a.URL) == "" {
		return "", fmt.Errorf("blackbox_web: url is required for action %s", action)
	}
	if !needsURL && strings.TrimSpace(a.URL) == "" && strings.TrimSpace(a.RequestFile) == "" {
		return "", fmt.Errorf("blackbox_web: url or request_file is required for action %s", action)
	}
	if strings.TrimSpace(a.URL) != "" {
		if _, err := url.ParseRequestURI(a.URL); err != nil {
			return "", fmt.Errorf("blackbox_web: invalid url: %w", err)
		}
	}
	client := t.client(scope)
	switch action {
	case "crawl":
		return t.execCrawl(ctx, client, scope, st, a)
	case "request":
		return t.execRequest(ctx, client, scope, st, a)
	case "path_matrix":
		return t.execPathMatrix(ctx, client, scope, st, a)
	case "auth_matrix":
		return t.execAuthMatrix(ctx, client, scope, st, a)
	case "inject_matrix":
		return t.execInjectMatrix(ctx, client, scope, st, a)
	case "redirect_matrix":
		return t.execRedirectMatrix(ctx, client, scope, st, a)
	case "idor_matrix":
		return t.execIDORMatrix(ctx, client, scope, st, a)
	default:
		return "", fmt.Errorf("blackbox_web: unknown action %q", a.Action)
	}
}

func (t *blackboxWebTool) execNote(st *blackboxState, a blackboxArgs) (string, error) {
	kind := strings.ToLower(strings.TrimSpace(a.Kind))
	if !slices.Contains([]string{"hypothesis", "deadend", "finding", "observation", "note"}, kind) {
		kind = "note"
	}
	summary := strings.TrimSpace(a.Summary)
	if summary == "" {
		return "", fmt.Errorf("blackbox_web: summary is required for action=note")
	}
	if len(summary) > 500 {
		summary = summary[:500]
	}
	st.Notes = append(st.Notes, blackboxNote{Time: time.Now().UTC().Format(time.RFC3339), Kind: kind, Summary: summary})
	if len(st.Notes) > blackboxMaxNotes {
		st.Notes = st.Notes[len(st.Notes)-blackboxMaxNotes:]
	}
	if err := t.saveState(st); err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	return fmt.Sprintf("recorded %s note #%d: %s", kind, len(st.Notes), summary), nil
}

var (
	bbAttrRe    = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"']+)["']`)
	bbQuotedRe  = regexp.MustCompile(`["'` + "`" + `](/[A-Za-z0-9_./?=&%:-]{1,160})["'` + "`" + `]`)
	bbSetCookie = regexp.MustCompile(`(?i)\b(?:flask|werkzeug|express|django|rails|php|nginx|apache|gunicorn|uvicorn|node\.js|tomcat)\b`)
)

func blackboxCrawlLinks(body []byte, base *url.URL) (map[string][]string, []string) {
	params := map[string][]string{}
	var queue []string
	add := func(raw string) {
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "javascript:") {
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		abs := base.ResolveReference(ref)
		if normalizeScopeHost(abs.Host) != normalizeScopeHost(base.Host) {
			return
		}
		path := abs.Path
		if path == "" {
			path = "/"
		}
		names := params[path]
		for name := range abs.Query() {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		params[path] = names
		if abs.Fragment == "" && (abs.Scheme == "http" || abs.Scheme == "https") && len(queue) < 50 {
			queue = append(queue, abs.String())
		}
	}
	for _, m := range bbAttrRe.FindAllSubmatch(body, -1) {
		add(string(m[1]))
	}
	for _, m := range bbQuotedRe.FindAllSubmatch(body, -1) {
		if strings.Contains(string(m[1]), "/") {
			add(string(m[1]))
		}
	}
	return params, queue
}

func (t *blackboxWebTool) mergeCrawlEndpoint(st *blackboxState, path string, names []string, framework, source string) {
	ep := st.Endpoints[path]
	if ep == nil && len(st.Endpoints) < blackboxMaxEndpoints {
		ep = &blackboxEndpoint{Framework: framework, Source: source}
		st.Endpoints[path] = ep
	}
	if ep == nil {
		return
	}
	if !slices.Contains(ep.Methods, "GET") {
		ep.Methods = append(ep.Methods, "GET")
	}
	for _, name := range names {
		if !slices.Contains(ep.Params, name) {
			ep.Params = append(ep.Params, name)
		}
	}
	sort.Strings(ep.Params)
	if ep.Framework == "" {
		ep.Framework = framework
	}
}

func (t *blackboxWebTool) execCrawl(ctx context.Context, client *http.Client, scope []string, st *blackboxState, a blackboxArgs) (string, error) {
	start, err := url.Parse(a.URL)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	if !blackboxHostAllowed(scope, start) {
		return "", fmt.Errorf("%w: host %q is outside scope %v", ErrBlackboxScope, start.Host, scope)
	}
	maxPages := a.MaxPages
	if maxPages <= 0 {
		maxPages = 5
	}
	if maxPages > 20 {
		maxPages = 20
	}
	queue := []string{a.URL}
	seen := map[string]bool{}
	discovered := map[string][]string{}
	var visited []string
	lastFramework := ""
	for len(queue) > 0 && len(visited) < maxPages {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur] {
			continue
		}
		seen[cur] = true
		res, err := t.do(ctx, client, scope, http.MethodGet, cur, a.Headers, a.Cookies, "", "")
		if err != nil {
			visited = append(visited, fmt.Sprintf("%s -> error: %v", cur, err))
			continue
		}
		t.record(st, res, a.Headers, a.Cookies, "")
		visited = append(visited, fmt.Sprintf("%s -> %d %dB hash=%s", cur, res.Status, res.Length, res.Hash))
		framework := ""
		if fw := bbSetCookie.FindString(string(res.Body) + " " + res.Headers["server"]); fw != "" {
			framework = strings.ToLower(fw)
			lastFramework = framework
		}
		base, _ := url.Parse(cur)
		params, links := blackboxCrawlLinks(res.Body, base)
		for path, names := range params {
			discovered[path] = names
			t.mergeCrawlEndpoint(st, path, names, framework, "crawl")
		}
		for _, link := range links {
			if !seen[link] {
				queue = append(queue, link)
			}
		}
	}
	if err := t.saveState(st); err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	paths := make([]string, 0, len(discovered))
	for path := range discovered {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var b strings.Builder
	fmt.Fprintf(&b, "crawl: visited %d page(s) framework=%s\n", len(visited), lastFramework)
	for _, v := range visited {
		fmt.Fprintf(&b, "- %s\n", v)
	}
	fmt.Fprintf(&b, "discovered endpoints (%d):\n", len(paths))
	for _, path := range paths {
		fmt.Fprintf(&b, "- %s params=%v\n", path, discovered[path])
	}
	fmt.Fprintf(&b, "coverage: %s", t.coverageLine(st))
	return b.String(), nil
}
