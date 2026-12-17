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
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"

	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

var (
	// ErrWebCrawlRejected means the host refused the target or arguments before anything was sent.
	ErrWebCrawlRejected = ErrScanRejected
	// ErrWebCrawlApprovalRequired: the target is outside scope and no person is attached to approve it.
	ErrWebCrawlApprovalRequired = errors.New("target is outside the scan scope and no approver is attached")
	// ErrWebCrawlDenied: the user declined scanning the target.
	ErrWebCrawlDenied = errors.New("the user declined scanning this target")
	// ErrWebCrawlUnconfined: the OS sandbox cannot confine the ZAP-on-PATH backend's network to the target.
	ErrWebCrawlUnconfined = errors.New("scan refused: the OS sandbox cannot confine its network to the target on this host")
	// ErrZapApprovalRequired: starting the ZAP container needs a person to approve it, and none is attached.
	ErrZapApprovalRequired = errors.New("starting the ZAP container needs a person to approve it, and this session has no approver")
	// ErrZapStartDenied: the user declined to start the ZAP container.
	ErrZapStartDenied = errors.New("the user declined to start the ZAP container")
)

// zapPathCandidates are tried in order; the first whose --version/-h exits 0 is used.
var zapPathCandidates = []string{"zap-baseline.py", "zap-full-scan.py", "zap.sh", "owasp-zap"}

// WebCrawlEndpoint is what web_crawl reads from the user's own settings.
type WebCrawlEndpoint struct {
	Scope     func() []string
	RateLimit int
	Runtime   string
	Memory    string
	// ListenSocket gives the scope proxy the Unix socket a Linux sandbox reaches it through.
	ListenSocket func(*egress.Proxy) error
}

type webCrawlTool struct {
	h        scannerHost
	ep       WebCrawlEndpoint
	now      func() time.Time
	lookPath func(string) (string, error)
}

func newWebCrawlTool(h scannerHost, ep WebCrawlEndpoint) *webCrawlTool {
	return &webCrawlTool{h: h, ep: ep, now: time.Now, lookPath: exec.LookPath}
}

func (t *webCrawlTool) Name() string { return "web_crawl" }
func (t *webCrawlTool) Description() string {
	return "Crawl one live web application and run an OWASP-style baseline audit. Sends real traffic: a target outside the user's scan scope is put to the user, who may allow it once, for the session, or always. Backend is chosen by the host, never by you: a ZAP installation on PATH or in a pinned container runs ZAP's baseline passive+active scan (injection, XSS, misconfiguration and more, mapped to CWE); with neither available, a native crawler runs instead, which only inventories pages and audits security headers and cookie flags, not a claim of OWASP coverage. The result says which backend answered. Pass a URL with target, or a workspace-relative HTTP request file with request_file (the host reads it so cookies and auth headers stay out of model history). The full report is saved under .sift/scans/ in the workspace."
}
func (t *webCrawlTool) ReadOnly() bool { return false }
func (t *webCrawlTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "target": { "type": "string", "description": "One http(s) URL. Required unless request_file is set." },
    "request_file": { "type": "string", "description": "Workspace-relative HTTP request file (method, path, Host header, optional Cookie/Authorization). Host derives the target when target is unset; its sensitive values are never echoed." },
    "max_pages": { "type": "integer", "description": "Pages the native fallback crawler visits (default 25, max 100). Ignored by the ZAP backend." },
    "timeout_min": { "type": "integer", "description": "Scan time limit in minutes (default 15, max 60)." }
  }
}`)
}

type webCrawlArgs struct {
	Target      string `json:"target"`
	RequestFile string `json:"request_file"`
	MaxPages    int    `json:"max_pages"`
	TimeoutMin  int    `json:"timeout_min"`
}

func (t *webCrawlTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a webCrawlArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("web_crawl: invalid args: %w", err)
	}
	var req webCrawlRequest
	targetArg := strings.TrimSpace(a.Target)
	if strings.TrimSpace(a.RequestFile) != "" {
		abs, ok := resolveConfinedPath(t.h.root, a.RequestFile)
		if !ok {
			return "", fmt.Errorf("web_crawl: %q: %w", a.RequestFile, ErrPathOutsideWorkspace)
		}
		raw, err := os.ReadFile(abs)
		if err != nil {
			return "", fmt.Errorf("web_crawl: reading request_file: %w", err)
		}
		if len(raw) > httpRequestFileMax {
			return "", fmt.Errorf("web_crawl: %w: request_file is over 2MiB", ErrWebCrawlRejected)
		}
		req, err = parseWebCrawlRequest(raw)
		if err != nil {
			return "", fmt.Errorf("web_crawl: %w", err)
		}
		if targetArg == "" {
			scheme := "https"
			targetArg = scheme + "://" + req.host
		}
	}
	if targetArg == "" {
		return "", fmt.Errorf("web_crawl: %w: target or request_file is required", ErrWebCrawlRejected)
	}
	target, err := parseScanTarget(targetArg)
	if err != nil {
		return "", fmt.Errorf("web_crawl: %w", err)
	}
	ips, err := resolveScanTarget(ctx, target.host)
	if err != nil {
		return "", fmt.Errorf("web_crawl: %w", err)
	}
	release, err := t.authorise(ctx, target.host, ips)
	if err != nil {
		return "", fmt.Errorf("web_crawl: %w", err)
	}
	defer release()
	timeout := clampTimeout(a.TimeoutMin*60, 15*60, 60*60)

	findings, backend, saved, err := t.runBackend(ctx, target, ips, req, clampCount(a.MaxPages, webCrawlNativeMaxPages, webCrawlNativeMaxPagesCap), timeout)
	if err != nil {
		return "", fmt.Errorf("web_crawl: %w", err)
	}
	return capRender(renderWebCrawlFindings(target.arg, backend, findings, 50, saved, req.secrets)), nil
}

func (t *webCrawlTool) authorise(ctx context.Context, host string, ips []net.IP) (func(), error) {
	scope := scopeOf(t.ep.Scope)
	return authoriseScan(ctx, scanAuth{scanner: "web_crawl", cli: "zap", required: ErrWebCrawlApprovalRequired, denied: ErrWebCrawlDenied, h: t.h},
		scope, t.rateLimit(), host, ips, "owasp-baseline")
}

func (t *webCrawlTool) rateLimit() int {
	return clampRate(t.ep.RateLimit, 10, 100)
}

// runBackend tries the PATH binary, then the pinned container, then the
// native crawler, in that order, & returns which one answered.
func (t *webCrawlTool) runBackend(ctx context.Context, target scanTarget, ips []net.IP, req webCrawlRequest, maxPages int, timeout time.Duration) ([]webCrawlFinding, string, string, error) {
	if bin, ok := t.detectZapPath(); ok {
		findings, out, err := t.runZapPath(ctx, bin, target, req, timeout)
		if err == nil {
			return findings, "zap (" + bin + ")", t.save(ctx, out, target.host, "zap"), nil
		}
		return nil, "", "", err
	}
	findings, out, err := t.runZapContainer(ctx, target, req, timeout)
	switch {
	case err == nil:
		return findings, "zap (container)", t.save(ctx, out, target.host, "zap"), nil
	case errors.Is(err, ErrZapNoRuntime), errors.Is(err, ErrZapStartDenied):
		authHeader, authValue := webCrawlAuthHeader(req)
		findings, pages, cerr := webCrawlNativeCrawl(ctx, target, ips, maxPages, authHeader, authValue, timeout)
		if cerr != nil {
			return nil, "", "", cerr
		}
		out := renderNativePages(pages)
		return findings, "native crawler (ZAP unavailable: " + err.Error() + ")", t.save(ctx, []byte(out), target.host, "native"), nil
	default:
		return nil, "", "", err
	}
}

func webCrawlAuthHeader(req webCrawlRequest) (string, string) {
	switch {
	case req.auth != "":
		return "Authorization", req.auth
	case req.cookie != "":
		return "Cookie", req.cookie
	}
	return "", ""
}

func zapReplacerConfig(name, value string) string {
	// Strip control characters that cannot appear in HTTP headers or ZAP -z args.
	clean := strings.Map(func(r rune) rune {
		if r == 0 || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, value)
	// ZAP's zap-baseline.py parses -z via shlex.split; single-quoting with '\''
	// prevents spaces, quotes, backslashes, or $ from splitting or expanding.
	quoted := "'" + strings.ReplaceAll("replacer.full_list(0).replacement="+clean, "'", `'\''`) + "'"
	return "-config replacer.full_list(0).description=auth -config replacer.full_list(0).enabled=true " +
		"-config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=" + name +
		" -config replacer.full_list(0).regex=false -config " + quoted
}

func renderNativePages(pages []string) string {
	return "pages visited:\n" + strings.Join(pages, "\n")
}

// detectZapPath finds a usable ZAP CLI on PATH, verifying it answers -h before
// anything scans. Not executed blind.
func (t *webCrawlTool) detectZapPath() (string, bool) {
	for _, name := range zapPathCandidates {
		path, err := t.lookPath(name)
		if err != nil {
			continue
		}
		// Some builds exit non-zero for -h; starting it proves the launcher runs.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(ctx, path, "-h").Run()
		cancel()
		return name, true
	}
	return "", false
}

// runZapPath runs zap-baseline.py (or compatible) once, under the sandbox,
// confined to the target via the shared scope proxy.
func (t *webCrawlTool) runZapPath(ctx context.Context, bin string, target scanTarget, req webCrawlRequest, timeout time.Duration) ([]webCrawlFinding, []byte, error) {
	if !t.h.sb.Enforce() || !sandbox.Available() || !sandbox.EgressSupported() {
		return nil, nil, ErrWebCrawlUnconfined
	}
	upstream := httpproxy.FromEnvironment().ProxyFunc()
	p, err := egress.Start(egress.Policy{Allow: []string{target.host}}, egress.Options{
		AllowLocalDestinations: true,
		Upstream:               func(r *http.Request) (*url.URL, error) { return upstream(r.URL) },
	})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: scope proxy: %w", ErrWebCrawlUnconfined, err)
	}
	defer p.Close()
	if sandbox.EgressNeedsSocket() {
		err := ErrWebCrawlUnconfined
		if t.ep.ListenSocket != nil {
			err = t.ep.ListenSocket(p)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: scope proxy socket: %w", ErrWebCrawlUnconfined, err)
		}
	}
	state, spec, cleanup, err := t.h.stateDir("sift-zap-")
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	spec.Network, spec.Egress = true, p
	token := egress.NewToken()
	env := append(p.Env(token), "HOME="+state, "XDG_CONFIG_HOME="+state, "XDG_DATA_HOME="+state)

	reportPath := filepath.Join(state, "zap-report.json")
	args := []string{"-t", target.arg, "-J", reportPath, "-m", "2", "-I"}
	if name, value := webCrawlAuthHeader(req); name != "" {
		args = append(args, "-z", zapReplacerConfig(name, value))
	}
	res, err := t.h.runUnder(ctx, spec, bin, args, env, timeout)
	refused := p.Refusals(token)
	if err != nil {
		return nil, nil, err
	}
	report, rerr := os.ReadFile(reportPath)
	if rerr != nil {
		return nil, nil, fmt.Errorf("%s produced no report (exit %d): %s", bin, res.exitCode, tailLines(res.stderr, 8))
	}
	findings, perr := parseZapReport(report)
	if perr != nil {
		return nil, report, perr
	}
	if len(refused) > 0 {
		findings = append(findings, webCrawlFinding{Name: "host: scope proxy refused " + strings.Join(refused, ", "), RiskCode: 0})
	}
	return findings, report, nil
}

// save writes the raw report under .sift/scans in the workspace and returns
// its workspace-relative path, or "" when there was nothing to keep.
func (t *webCrawlTool) save(ctx context.Context, out []byte, subject, kind string) string {
	if len(out) == 0 {
		return ""
	}
	rel := filepath.Join(".sift", "scans", "webcrawl-"+kind+"-"+t.now().UTC().Format("20060102T150405Z")+".json")
	abs := filepath.Join(t.h.root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return ""
	}
	if err := os.WriteFile(abs, out, 0o600); err != nil {
		return ""
	}
	t.h.ledger().artifactFor(ctx, "web_crawl", subject, rel, out)
	return filepath.ToSlash(rel)
}
