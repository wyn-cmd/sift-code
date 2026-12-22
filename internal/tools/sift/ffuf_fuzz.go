package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"

	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

var (
	// ErrFfufApprovalRequired: the target is outside scope and no person is attached to approve it.
	ErrFfufApprovalRequired = errors.New("target is outside the scan scope and no approver is attached")
	// ErrFfufDenied: the user declined this ffuf fuzzing run.
	ErrFfufDenied = errors.New("the user declined this ffuf fuzzing run")
	// ErrFfufUnconfined: the OS sandbox cannot confine ffuf's network to the approved target.
	ErrFfufUnconfined = errors.New("ffuf fuzz refused: the OS sandbox cannot confine its network to the target on this host")
	// ErrFfufRejected means the host refused the arguments before anything was sent.
	ErrFfufRejected = ErrScanRejected
)

var ffufCodeListPattern = regexp.MustCompile(`^[0-9]+(,[0-9]+)*$`)

var ffufDefaultWordlist = strings.Join([]string{
	"admin", "api", "api/v1", "api/v2", "assets", "backup", "backups", "config",
	"config.php", "dashboard", "debug", "dev", "docs", "download", "env", ".env",
	".git/HEAD", "graphql", "health", "index.php", "info.php", "internal", "login",
	"logout", "metrics", "openapi.json", "phpinfo.php", "register", "robots.txt",
	"secret", "server-status", "sitemap.xml", "static", "status", "swagger.json",
	"test", "upload", "uploads", "user", "users", "v1", "v2", "wp-login.php",
}, "\n") + "\n"

// FfufEndpoint is what ffuf_fuzz reads from the user's own settings.
type FfufEndpoint struct {
	Scope        func() []string
	RateLimit    int
	ListenSocket func(*egress.Proxy) error
}

type ffufFuzzTool struct {
	h   scannerHost
	ep  FfufEndpoint
	now func() time.Time
}

func newFfufFuzzTool(h scannerHost, ep FfufEndpoint) *ffufFuzzTool {
	return &ffufFuzzTool{h: h, ep: ep, now: time.Now}
}

func (t *ffufFuzzTool) Name() string { return "ffuf_fuzz" }
func (t *ffufFuzzTool) Description() string {
	return "Fuzz directories, files, parameters, or virtual hosts on one live HTTP(S) target with ffuf, confined to the approved target and rate-limited. Sends real traffic: a target outside the user's scan scope asks a person for approval. Place FUZZ in target (e.g. https://app.example/FUZZ or https://app.example/?id=FUZZ); if omitted, /FUZZ is appended to a path-only URL. Pass a workspace-relative wordlist or omit wordlist to use a built-in starter path list. For authenticated fuzzing use request_file (workspace HTTP request holding Host, Cookie/Authorization, headers & body; sensitive values are never echoed) or pass headers/cookies/body directly. JSON results are saved under .sift/scans/."
}
func (t *ffufFuzzTool) ReadOnly() bool { return false }
func (t *ffufFuzzTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "target": { "type": "string", "description": "One http(s) URL, typically containing FUZZ (e.g. http://target/FUZZ). If FUZZ is absent, /FUZZ is appended to a path-only URL. Optional when request_file is set." },
    "request_file": { "type": "string", "description": "Workspace-relative raw HTTP request file providing the target, method, headers, Cookie/Authorization & body; sensitive values are redacted from output and saved results." },
    "wordlist": { "type": "string", "description": "Optional workspace-relative wordlist file. Omit to use a small built-in common-paths list." },
    "method": { "type": "string", "enum": ["GET","POST","HEAD","PUT","PATCH","DELETE","OPTIONS"], "description": "HTTP method (default GET, or POST when a body is set)." },
    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Extra HTTP request headers (for example Authorization or X-API-Key)." },
    "cookies": { "type": "string", "description": "Raw Cookie header value for authenticated fuzzing." },
    "body": { "type": "string", "description": "Optional request body sent with every probe." },
    "extensions": { "type": "string", "description": "Comma-separated extensions (e.g. '.php,.bak,.txt')." },
    "match_codes": { "type": "string", "description": "Comma-separated HTTP status codes to match (default '200,204,301,302,307,401,403,405')." },
    "filter_codes": { "type": "string", "description": "Comma-separated HTTP status codes to filter out (e.g. '404')." },
    "filter_size": { "type": "string", "description": "Comma-separated response byte sizes to filter out." },
    "filter_words": { "type": "string", "description": "Comma-separated word counts to filter out." },
    "filter_lines": { "type": "string", "description": "Comma-separated line counts to filter out." },
    "vhost_domain": { "type": "string", "description": "Optional base domain to send Host: FUZZ.<domain> for virtual-host fuzzing." },
    "max_results": { "type": "integer", "description": "Maximum matched endpoints to list (default 50, max 200)." },
    "timeout_sec": { "type": "integer", "description": "Time limit in seconds (default 120, max 600)." }
  }
}`)
}

type ffufArgs struct {
	Target      string            `json:"target"`
	RequestFile string            `json:"request_file"`
	Wordlist    string            `json:"wordlist"`
	Method      string            `json:"method"`
	Headers     map[string]string `json:"headers"`
	Cookies     string            `json:"cookies"`
	Body        string            `json:"body"`
	Extensions  string            `json:"extensions"`
	MatchCodes  string            `json:"match_codes"`
	FilterCodes string            `json:"filter_codes"`
	FilterSize  string            `json:"filter_size"`
	FilterWords string            `json:"filter_words"`
	FilterLines string            `json:"filter_lines"`
	VhostDomain string            `json:"vhost_domain"`
	MaxResults  int               `json:"max_results"`
	TimeoutSec  int               `json:"timeout_sec"`
}

type ffufRequestInput struct {
	target  string
	method  string
	headers map[string]string
	cookies string
	body    string
	secrets []string
}

// loadFfufRequestFile reads a workspace raw HTTP request file into ffuf's
// target, method, headers, cookie, body & secret redaction set.
func loadFfufRequestFile(root, rel string) (ffufRequestInput, error) {
	abs, ok := resolveConfinedPath(root, rel)
	if !ok {
		return ffufRequestInput{}, fmt.Errorf("%q: %w", rel, ErrPathOutsideWorkspace)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return ffufRequestInput{}, err
	}
	if !info.Mode().IsRegular() {
		return ffufRequestInput{}, fmt.Errorf("%w: request_file %q is not a regular file", ErrFfufRejected, rel)
	}
	if info.Size() > httpRequestFileMax {
		return ffufRequestInput{}, fmt.Errorf("%w: request_file is over 2MiB", ErrFfufRejected)
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return ffufRequestInput{}, err
	}
	req, err := parseHTTPRequestFile(raw)
	if err != nil {
		return ffufRequestInput{}, err
	}
	req.addSecretHeaders(sqliSensitiveHeader)
	req.addSecretBody()
	req.sortSecrets()
	target := req.target
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		u, perr := url.Parse(target)
		if perr != nil || u.Host == "" {
			return ffufRequestInput{}, fmt.Errorf("%w: request_file target is not a valid URL", ErrFfufRejected)
		}
	} else {
		if !strings.HasPrefix(target, "/") {
			target = "/" + target
		}
		target = "https://" + req.host + target
	}
	headers := map[string]string{}
	for _, h := range req.headers {
		switch h.name {
		case "host", "content-length", "connection", "transfer-encoding", "proxy-connection", "cookie":
			continue
		}
		headers[http.CanonicalHeaderKey(h.name)] = h.value
	}
	return ffufRequestInput{
		target: target, method: req.method, headers: headers,
		cookies: req.header("cookie"), body: req.body, secrets: req.secrets,
	}, nil
}

type ffufOutput struct {
	Results []ffufResult `json:"results"`
}

type ffufResult struct {
	URL    string `json:"url"`
	Host   string `json:"host"`
	Status int    `json:"status"`
	Length int    `json:"length"`
	Words  int    `json:"words"`
	Lines  int    `json:"lines"`
}

func (t *ffufFuzzTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a ffufArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("ffuf_fuzz: invalid args: %w", err)
	}
	var secrets []string
	if strings.TrimSpace(a.RequestFile) != "" {
		in, err := loadFfufRequestFile(t.h.root, a.RequestFile)
		if err != nil {
			return "", fmt.Errorf("ffuf_fuzz: %w", err)
		}
		if strings.TrimSpace(a.Target) == "" {
			a.Target = in.target
		}
		if strings.TrimSpace(a.Method) == "" {
			a.Method = in.method
		}
		if strings.TrimSpace(a.Cookies) == "" {
			a.Cookies = in.cookies
		}
		if a.Body == "" {
			a.Body = in.body
		}
		merged := map[string]string{}
		for k, v := range in.headers {
			merged[k] = v
		}
		for k, v := range a.Headers {
			merged[k] = v
		}
		a.Headers = merged
		secrets = append(secrets, in.secrets...)
	}
	if strings.TrimSpace(a.Target) == "" {
		return "", fmt.Errorf("ffuf_fuzz: %w: target or request_file is required", ErrFfufRejected)
	}
	secrets = ffufArgSecrets(a, secrets)
	targetURL, host, err := parseFfufTarget(a.Target)
	if err != nil {
		return "", fmt.Errorf("ffuf_fuzz: %w", err)
	}
	wordlistPath, cleanupWordlist, err := t.resolveWordlist(a.Wordlist)
	if err != nil {
		return "", fmt.Errorf("ffuf_fuzz: %w", err)
	}
	defer cleanupWordlist()

	extraFlags, err := buildFfufFilterArgs(a)
	if err != nil {
		return "", fmt.Errorf("ffuf_fuzz: %w", err)
	}
	ips, err := resolveScanTarget(ctx, host)
	if err != nil {
		return "", fmt.Errorf("ffuf_fuzz: %w", err)
	}
	if !t.h.sb.Enforce() || !sandbox.Available() || !sandbox.EgressSupported() {
		return "", fmt.Errorf("ffuf_fuzz: %w", ErrFfufUnconfined)
	}
	release, err := t.authorise(ctx, host, ips)
	if err != nil {
		return "", fmt.Errorf("ffuf_fuzz: %w", err)
	}
	defer release()

	outBytes, refused, err := t.run(ctx, host, targetURL, wordlistPath, extraFlags, clampTimeout(a.TimeoutSec, 120, 600))
	if err != nil {
		return "", fmt.Errorf("ffuf_fuzz: %w", err)
	}
	var parsed ffufOutput
	if len(outBytes) > 0 {
		if err := json.Unmarshal(outBytes, &parsed); err != nil {
			return "", fmt.Errorf("ffuf_fuzz: %w (invalid JSON): %v", ErrScannerOutput, err)
		}
	}
	if parsed.Results == nil {
		parsed.Results = []ffufResult{}
	}
	for i := range parsed.Results {
		parsed.Results[i].URL = redactRequestSecrets(parsed.Results[i].URL, secrets)
		parsed.Results[i].Host = redactRequestSecrets(parsed.Results[i].Host, secrets)
	}
	saved := ""
	if len(outBytes) > 0 {
		// Results-only JSON keeps ffuf's command line (which carries headers & cookies) out of the workspace.
		if clean, merr := json.MarshalIndent(parsed, "", "  "); merr == nil {
			saved = t.save(ctx, clean, host)
		}
	}
	return capRender(renderFfufResults(host, ips, parsed.Results, saved, refused, clampCount(a.MaxResults, 50, 200))), nil
}

func ffufArgSecrets(a ffufArgs, secrets []string) []string {
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) >= 4 && !slices.Contains(secrets, v) {
			secrets = append(secrets, v)
		}
	}
	for k, v := range a.Headers {
		if !sqliSensitiveHeader(strings.ToLower(k)) {
			continue
		}
		add(v)
		if strings.EqualFold(k, "Cookie") {
			ffufAddCookieSecrets(v, add)
		}
	}
	if a.Cookies != "" {
		add(a.Cookies)
		ffufAddCookieSecrets(a.Cookies, add)
	}
	if a.Body != "" {
		add(a.Body)
		for _, pair := range strings.Split(a.Body, "&") {
			if _, value, ok := strings.Cut(pair, "="); ok {
				add(value)
			}
		}
	}
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return secrets
}

func ffufAddCookieSecrets(cookie string, add func(string)) {
	for _, pair := range strings.Split(cookie, ";") {
		if _, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
			add(value)
		}
	}
}

var ffufHeaderName = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

func parseFfufTarget(raw string) (targetURL, host string, err error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return "", "", fmt.Errorf("%w: target must be an http(s) URL, got %q", ErrFfufRejected, raw)
	}
	target, err := parseScanTarget(raw)
	if err != nil {
		return "", "", err
	}
	u, err := url.Parse(target.arg)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", "", fmt.Errorf("%w: invalid http(s) URL %q", ErrFfufRejected, raw)
	}
	full := target.arg
	if !strings.Contains(full, "FUZZ") {
		if strings.Contains(full, "?") {
			return "", "", fmt.Errorf("%w: target URL has a query and no FUZZ marker", ErrFfufRejected)
		}
		full = strings.TrimRight(full, "/") + "/FUZZ"
	}
	return full, target.host, nil
}

func (t *ffufFuzzTool) resolveWordlist(rel string) (string, func(), error) {
	noop := func() {}
	rel = strings.TrimSpace(rel)
	if rel != "" {
		safe, err := t.h.confine(rel, "")
		if err != nil {
			return "", noop, fmt.Errorf("%q: %w", rel, err)
		}
		abs := filepath.Join(t.h.root, safe)
		info, err := os.Stat(abs)
		if err != nil || !info.Mode().IsRegular() {
			return "", noop, fmt.Errorf("%w: wordlist %q is not a regular file", ErrFfufRejected, rel)
		}
		return abs, noop, nil
	}
	f, err := os.CreateTemp("", "sift-ffuf-wl-*.txt")
	if err != nil {
		return "", noop, err
	}
	if _, err := f.WriteString(ffufDefaultWordlist); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", noop, err
	}
	f.Close()
	return f.Name(), func() { os.Remove(f.Name()) }, nil
}

func buildFfufFilterArgs(a ffufArgs) ([]string, error) {
	var args []string
	method := strings.ToUpper(strings.TrimSpace(a.Method))
	if method == "" {
		method = "GET"
		if a.Body != "" {
			method = "POST"
		}
	}
	switch method {
	case "GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS":
		args = append(args, "-X", method)
	default:
		return nil, fmt.Errorf("%w: unsupported method %q", ErrFfufRejected, a.Method)
	}

	headerNames := make([]string, 0, len(a.Headers))
	for name := range a.Headers {
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)
	for _, name := range headerNames {
		if strings.EqualFold(name, "Cookie") && a.Cookies != "" {
			continue
		}
		if !ffufHeaderName.MatchString(name) {
			return nil, fmt.Errorf("%w: invalid header name %q", ErrFfufRejected, name)
		}
		value := a.Headers[name]
		if len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return nil, fmt.Errorf("%w: invalid value for header %q", ErrFfufRejected, name)
		}
		args = append(args, "-H", name+": "+value)
	}
	if a.Cookies != "" {
		if len(a.Cookies) > 8192 || strings.ContainsAny(a.Cookies, "\x00\r\n") {
			return nil, fmt.Errorf("%w: invalid cookies value", ErrFfufRejected)
		}
		args = append(args, "-H", "Cookie: "+a.Cookies)
	}
	if a.Body != "" {
		args = append(args, "-d", a.Body)
	}

	matchCodes := strings.TrimSpace(a.MatchCodes)
	if matchCodes == "" {
		matchCodes = "200,204,301,302,307,401,403,405"
	}
	if !ffufCodeListPattern.MatchString(matchCodes) {
		return nil, fmt.Errorf("%w: invalid match_codes %q", ErrFfufRejected, a.MatchCodes)
	}
	args = append(args, "-mc", matchCodes)

	for _, f := range []struct {
		flag, val string
	}{
		{"-fc", a.FilterCodes},
		{"-fs", a.FilterSize},
		{"-fw", a.FilterWords},
		{"-fl", a.FilterLines},
	} {
		v := strings.TrimSpace(f.val)
		if v == "" {
			continue
		}
		if !ffufCodeListPattern.MatchString(v) {
			return nil, fmt.Errorf("%w: invalid %s value %q", ErrFfufRejected, f.flag, v)
		}
		args = append(args, f.flag, v)
	}

	if ext := strings.TrimSpace(a.Extensions); ext != "" {
		if strings.ContainsAny(ext, " \t\r\n") || strings.HasPrefix(ext, "-") {
			return nil, fmt.Errorf("%w: invalid extensions %q", ErrFfufRejected, a.Extensions)
		}
		args = append(args, "-e", ext)
	}
	if vhost := strings.TrimSpace(a.VhostDomain); vhost != "" {
		if strings.ContainsAny(vhost, " \t\r\n/:") || strings.HasPrefix(vhost, "-") {
			return nil, fmt.Errorf("%w: invalid vhost_domain %q", ErrFfufRejected, a.VhostDomain)
		}
		args = append(args, "-H", "Host: FUZZ."+vhost)
	}
	return args, nil
}

func (t *ffufFuzzTool) authorise(ctx context.Context, host string, ips []net.IP) (func(), error) {
	return authoriseScan(ctx, scanAuth{
		scanner:  "ffuf_fuzz",
		cli:      "ffuf",
		required: ErrFfufApprovalRequired,
		denied:   ErrFfufDenied,
		h:        t.h,
	}, scopeOf(t.ep.Scope), t.rateLimit(), host, ips, "fuzz")
}

func (t *ffufFuzzTool) rateLimit() int {
	return clampRate(t.ep.RateLimit, 30, 300)
}

func (t *ffufFuzzTool) run(ctx context.Context, host, targetURL, wordlist string, extra []string, timeout time.Duration) ([]byte, []string, error) {
	upstream := httpproxy.FromEnvironment().ProxyFunc()
	p, err := egress.Start(egress.Policy{Allow: []string{host}}, egress.Options{
		AllowLocalDestinations: true,
		Upstream:               func(r *http.Request) (*url.URL, error) { return upstream(r.URL) },
	})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: scope proxy: %w", ErrFfufUnconfined, err)
	}
	defer p.Close()
	if sandbox.EgressNeedsSocket() {
		err := ErrFfufUnconfined
		if t.ep.ListenSocket != nil {
			err = t.ep.ListenSocket(p)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: scope proxy socket: %w", ErrFfufUnconfined, err)
		}
	}

	outFile, err := os.CreateTemp("", "sift-ffuf-out-*.json")
	if err != nil {
		return nil, nil, err
	}
	outPath := outFile.Name()
	outFile.Close()
	defer os.Remove(outPath)

	spec := t.h.sb
	spec.Network, spec.Egress = true, p
	token := egress.NewToken()
	args := []string{
		"-u", targetURL,
		"-w", wordlist,
		"-of", "json",
		"-o", outPath,
		"-s",
		"-rate", strconv.Itoa(t.rateLimit()),
		"-t", "10",
		"-timeout", "10",
		"-x", "http://" + token + "@" + p.Addr(),
	}
	args = append(args, extra...)
	res, err := t.h.runUnder(ctx, spec, "ffuf", args, p.Env(token), timeout)
	refused := p.Refusals(token)
	if err != nil {
		return nil, refused, err
	}
	if res.exitCode != 0 {
		return nil, refused, fmt.Errorf("ffuf exited %d: %s", res.exitCode, tailLines(res.stderr, 8))
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		return nil, refused, err
	}
	return data, refused, nil
}

func (t *ffufFuzzTool) save(ctx context.Context, out []byte, subject string) string {
	if len(out) == 0 {
		return ""
	}
	rel := filepath.Join(".sift", "scans", "ffuf-"+t.now().UTC().Format("20060102T150405Z")+".json")
	abs := filepath.Join(t.h.root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return ""
	}
	if err := os.WriteFile(abs, out, 0o600); err != nil {
		return ""
	}
	t.h.ledger().artifactFor(ctx, "ffuf_fuzz", subject, rel, out)
	return filepath.ToSlash(rel)
}

func renderFfufResults(host string, ips []net.IP, results []ffufResult, saved string, refused []string, max int) string {
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Status != results[j].Status {
			return results[i].Status < results[j].Status
		}
		return results[i].URL < results[j].URL
	})
	var b strings.Builder
	fmt.Fprintf(&b, "ffuf_fuzz on %s (%s): %d matched", host, strings.Join(addressList(ips), ", "), len(results))
	if saved != "" {
		fmt.Fprintf(&b, " (saved %s)", saved)
	}
	b.WriteString("\n")
	for i, r := range results {
		if i == max {
			fmt.Fprintf(&b, "... %d more matches omitted (raise max_results or see %s)\n", len(results)-max, saved)
			break
		}
		fmt.Fprintf(&b, "- [%d] %s (len=%d, words=%d, lines=%d)\n", r.Status, r.URL, r.Length, r.Words, r.Lines)
	}
	if len(refused) > 0 {
		fmt.Fprintf(&b, "out-of-scope requests blocked by proxy: %d\n", len(refused))
	}
	return b.String()
}
