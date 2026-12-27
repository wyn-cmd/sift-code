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
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpproxy"

	"reasonix/internal/platform/browser"
	"reasonix/internal/safety/egress"
)

var (
	// ErrBrowserScanApprovalRequired means a browser target is outside scope and no person is attached.
	ErrBrowserScanApprovalRequired = errors.New("browser target is outside the scan scope and no approver is attached")
	// ErrBrowserScanDenied means the user declined browsing this target.
	ErrBrowserScanDenied = errors.New("the user declined browsing this target")
	// ErrBrowserScanRejected means the browser arguments were refused before a page opened.
	ErrBrowserScanRejected = ErrScanRejected
)

// BrowserEndpoint is what browser_scan reads from the user's settings. Scope is
// the web_crawl/zap target scope (shared active web testing scope).
type BrowserEndpoint struct {
	Scope      func() []string
	Executable string
	RateLimit  int
}

type browserScanTool struct {
	root string
	h    scannerHost
	ep   BrowserEndpoint
	mu   sync.Mutex

	session    *browser.Session
	proxy      *egress.Proxy
	release    func()
	profileDir string
	targetHost string
	tabID      string
	openedAt   time.Time
	refused    int
}

func newBrowserScanTool(h scannerHost, ep BrowserEndpoint) *browserScanTool {
	return &browserScanTool{root: h.root, h: h, ep: ep}
}

func (*browserScanTool) Name() string                                     { return "browser_scan" }
func (*browserScanTool) ReadOnly() bool                                   { return false }
func (*browserScanTool) Sequential(context.Context, json.RawMessage) bool { return true }
func (*browserScanTool) Description() string {
	return "Scope-confined headless browser for authenticated and JavaScript-heavy web applications. Opens one target host per session through a host egress proxy that admits only that host; the target uses the web_crawl scope (sift-code zap scope add ...) and the same engagement authorisation, testing window and approval card as other active tools. Actions: open (url; starts the session), snapshot (page accessibility tree with element refs), find (text), act (click/fill/type/press/select/scroll/eval/back/forward/reload/wait; steps use browser refs), network (requests made by the page), status, close. Typing into password/one-time-code fields is refused in this tool; use request_file with HTTP tools or the browser approval path for secret entry. Close the session before switching target hosts."
}
func (*browserScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["open", "snapshot", "find", "act", "network", "status", "close"] },
    "url": { "type": "string", "description": "open: http(s) URL; its host becomes the session's only allowed target host." },
    "text": { "type": "string", "description": "find/network: substring filter." },
    "offset": { "type": "integer", "description": "snapshot: first line offset (default 0)." },
    "limit": { "type": "integer", "description": "snapshot/network: maximum lines (default 250/40, max 1000/200)." },
    "steps": { "type": "array", "description": "act: ordered browser steps.",
      "items": { "type": "object", "required": ["action"], "properties": {
        "action": { "type": "string", "enum": ["click", "double_click", "hover", "fill", "type", "press", "select", "scroll", "upload", "wait", "wait_for", "dialog", "eval", "resize", "back", "forward", "reload"] },
        "ref": { "type": "string" }, "text": { "type": "string" }, "script": { "type": "string" },
        "key": { "type": "string" }, "values": { "type": "array", "items": { "type": "string" } },
        "x": { "type": "number" }, "y": { "type": "number" }, "delta_x": { "type": "number" }, "delta_y": { "type": "number" },
        "to_ref": { "type": "string" }, "to_x": { "type": "number" }, "to_y": { "type": "number" },
        "files": { "type": "array", "items": { "type": "string" } },
        "width": { "type": "integer" }, "height": { "type": "integer" }, "ms": { "type": "integer" }, "accept": { "type": "boolean" }
      } } }
  }
}`)
}

type browserScanArgs struct {
	Action string         `json:"action"`
	URL    string         `json:"url"`
	Text   string         `json:"text"`
	Offset int            `json:"offset"`
	Limit  int            `json:"limit"`
	Steps  []browser.Step `json:"steps"`
}

func (t *browserScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a browserScanArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("browser_scan: invalid args: %w", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "open":
		return t.open(ctx, a)
	case "snapshot":
		return t.snapshot(ctx, a)
	case "find":
		return t.find(ctx, a)
	case "act":
		return t.act(ctx, a)
	case "network":
		return t.network(a)
	case "status":
		return t.status(), nil
	case "close":
		return t.close(), nil
	default:
		return "", fmt.Errorf("%w: action must be open, snapshot, find, act, network, status, or close", ErrBrowserScanRejected)
	}
}

func (t *browserScanTool) open(ctx context.Context, a browserScanArgs) (string, error) {
	rawURL := strings.TrimSpace(a.URL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("%w: url must be an absolute http(s) URL with no credentials", ErrBrowserScanRejected)
	}
	host := strings.ToLower(u.Hostname())
	if t.session != nil {
		if t.targetHost != host {
			return "", fmt.Errorf("%w: a browser session is already open for %s; close it before switching hosts", ErrBrowserScanRejected, t.targetHost)
		}
		info, err := t.session.Open(ctx, u.String(), t.tabID, false)
		if err != nil {
			return "", fmt.Errorf("browser_scan: open: %w", err)
		}
		t.tabID = info.ID
		return t.renderSnapshot(ctx, 0, 250)
	}
	ips, err := resolveScanTarget(ctx, host)
	if err != nil {
		return "", fmt.Errorf("browser_scan: %w", err)
	}
	release, err := t.authorise(ctx, host, ips)
	if err != nil {
		return "", fmt.Errorf("browser_scan: %w", err)
	}
	cleanup := func() {
		if release != nil {
			release()
			release = nil
		}
	}
	upstream := httpproxy.FromEnvironment().ProxyFunc()
	p, err := egress.Start(egress.Policy{Allow: []string{host}}, egress.Options{
		AllowLocalDestinations: true,
		Upstream:               func(r *http.Request) (*url.URL, error) { return upstream(r.URL) },
	})
	if err != nil {
		cleanup()
		return "", fmt.Errorf("browser_scan: scope proxy: %w", err)
	}
	dir, err := os.MkdirTemp("", "sift-browser-")
	if err != nil {
		_ = p.Close()
		cleanup()
		return "", fmt.Errorf("browser_scan: profile: %w", err)
	}
	sess := browser.NewSession(browser.Config{
		Launch: browser.LaunchSpec{Executable: t.ep.Executable, ProfileDir: dir, Headless: true, Proxy: "http://" + p.Addr()},
		Roots:  []string{t.root},
		Pool:   &browser.Pool{},
	})
	info, openErr := sess.Open(ctx, u.String(), "", false)
	if openErr != nil {
		sess.Close()
		_ = p.Close()
		_ = os.RemoveAll(dir)
		cleanup()
		return "", fmt.Errorf("browser_scan: open: %w", openErr)
	}
	t.session, t.proxy, t.release, t.profileDir, t.targetHost, t.tabID = sess, p, release, dir, host, info.ID
	t.openedAt = time.Now()
	t.refused = 0
	out, snapErr := t.renderSnapshot(ctx, 0, 250)
	if snapErr != nil {
		t.close()
		return "", snapErr
	}
	return fmt.Sprintf("browser session opened for %s through a host-only egress proxy\n%s", host, out), nil
}

func (t *browserScanTool) authorise(ctx context.Context, host string, ips []net.IP) (func(), error) {
	scope := scopeOf(t.ep.Scope)
	rate := clampRate(t.ep.RateLimit, 10, 100)
	return authoriseScan(ctx, scanAuth{
		scanner: "browser_scan", cli: "zap", required: ErrBrowserScanApprovalRequired, denied: ErrBrowserScanDenied, h: t.h,
	}, scope, rate, host, ips, "browser")
}

func (t *browserScanTool) requireSession() error {
	if t.session == nil {
		return fmt.Errorf("%w: no browser session is open; call action=open first", ErrBrowserScanRejected)
	}
	return nil
}

func (t *browserScanTool) snapshot(ctx context.Context, a browserScanArgs) (string, error) {
	if err := t.requireSession(); err != nil {
		return "", err
	}
	limit := clampCount(a.Limit, 250, 1000)
	return t.renderSnapshot(ctx, max(a.Offset, 0), limit)
}

func (t *browserScanTool) renderSnapshot(ctx context.Context, offset, limit int) (string, error) {
	snap, err := t.session.Snapshot(ctx, t.tabID, "")
	if err != nil {
		return "", fmt.Errorf("browser_scan: snapshot: %w", err)
	}
	var b strings.Builder
	title := snap.Tab.Title
	if title == "" {
		title = "(untitled)"
	}
	fmt.Fprintf(&b, "Tab %s: %s - %s\n", snap.Tab.ID, title, snap.Tab.URL)
	if snap.Dialog != nil {
		fmt.Fprintf(&b, "A %s dialog is open: %q. Answer it with a dialog step.\n", snap.Dialog.Type, snap.Dialog.Message)
	}
	total := len(snap.Lines)
	if total == 0 {
		b.WriteString("The page shows nothing.\n")
		return b.String(), nil
	}
	start := min(offset, total)
	end := min(start+limit, total)
	if start > 0 || end < total {
		fmt.Fprintf(&b, "Lines %d-%d of %d.\n", start+1, end, total)
	}
	for _, line := range snap.Lines[start:end] {
		b.WriteString(line + "\n")
	}
	return b.String(), nil
}

func (t *browserScanTool) find(ctx context.Context, a browserScanArgs) (string, error) {
	if err := t.requireSession(); err != nil {
		return "", err
	}
	text := strings.ToLower(strings.TrimSpace(a.Text))
	if text == "" {
		return "", fmt.Errorf("%w: find needs text", ErrBrowserScanRejected)
	}
	snap, err := t.session.Snapshot(ctx, t.tabID, "")
	if err != nil {
		return "", fmt.Errorf("browser_scan: find: %w", err)
	}
	limit := clampCount(a.Limit, 40, 200)
	var b strings.Builder
	found := 0
	for i, line := range snap.Lines {
		if !strings.Contains(strings.ToLower(line), text) {
			continue
		}
		found++
		if found <= limit {
			fmt.Fprintf(&b, "%d: %s\n", i+1, strings.TrimRight(line, " "))
		}
	}
	if found == 0 {
		return fmt.Sprintf("No line of this page's %d carries %q.\n", len(snap.Lines), a.Text), nil
	}
	if found > limit {
		fmt.Fprintf(&b, "%d of %d matching lines shown.\n", limit, found)
	} else {
		fmt.Fprintf(&b, "%d line(s) of this page's %d.\n", found, len(snap.Lines))
	}
	return b.String(), nil
}

func (t *browserScanTool) act(ctx context.Context, a browserScanArgs) (string, error) {
	if err := t.requireSession(); err != nil {
		return "", err
	}
	if len(a.Steps) == 0 {
		return "", fmt.Errorf("%w: act needs steps", ErrBrowserScanRejected)
	}
	origin := browser.OriginOf(t.session.PageURL(t.tabID))
	res, stepErr := t.session.Act(ctx, t.tabID, a.Steps, false, origin)
	var b strings.Builder
	fmt.Fprintf(&b, "Completed %d of %d step(s).\n", res.Done, len(a.Steps))
	for i, note := range res.Notes {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, note)
	}
	if stepErr != nil && res.FailedAt >= 0 {
		fmt.Fprintf(&b, "Step %d failed: %v\n", res.FailedAt+1, stepErr)
	}
	for _, e := range res.Logs {
		fmt.Fprintf(&b, "[%s] %s: %s\n", e.Level, e.Kind, e.Text)
	}
	if res.Tab.ID != "" {
		if snap, err := t.session.Snapshot(ctx, t.tabID, ""); err == nil {
			limit := min(len(snap.Lines), 120)
			for _, line := range snap.Lines[:limit] {
				b.WriteString(line + "\n")
			}
			if len(snap.Lines) > limit {
				fmt.Fprintf(&b, "... %d more lines; call action=snapshot\n", len(snap.Lines)-limit)
			}
		}
	}
	if t.proxy != nil {
		if refs := t.proxy.Refusals(""); len(refs) > 0 {
			t.refused += len(refs)
			fmt.Fprintf(&b, "out-of-scope requests blocked by proxy: %s\n", strings.Join(refs, ", "))
		}
	}
	if stepErr != nil {
		return b.String(), fmt.Errorf("browser_scan: act: %w", stepErr)
	}
	return b.String(), nil
}

func (t *browserScanTool) network(a browserScanArgs) (string, error) {
	if err := t.requireSession(); err != nil {
		return "", err
	}
	requests, info, err := t.session.Requests(t.tabID)
	if err != nil {
		return "", fmt.Errorf("browser_scan: network: %w", err)
	}
	limit := clampCount(a.Limit, 40, 200)
	match := strings.ToLower(strings.TrimSpace(a.Text))
	var b strings.Builder
	fmt.Fprintf(&b, "Tab %s: %s - %s\n", info.ID, info.Title, info.URL)
	kept := 0
	for i := len(requests) - 1; i >= 0 && kept < limit; i-- {
		r := requests[i]
		if match != "" && !strings.Contains(strings.ToLower(r.URL), match) {
			continue
		}
		fmt.Fprintf(&b, "- %s %s", r.Method, r.URL)
		if r.Kind != "" {
			b.WriteString(" [" + r.Kind + "]")
		}
		if r.Failed != "" {
			b.WriteString(" → failed: " + r.Failed)
		} else if r.Status != 0 {
			fmt.Fprintf(&b, " → %d", r.Status)
		}
		b.WriteString("\n")
		kept++
	}
	if kept == 0 {
		b.WriteString("No matching page request.\n")
	}
	return b.String(), nil
}

func (t *browserScanTool) status() string {
	if t.session == nil {
		return "browser_scan: no browser session open\n"
	}
	return fmt.Sprintf("browser_scan: host=%s tab=%s opened_at=%s blocked_requests=%d\n",
		t.targetHost, t.tabID, t.openedAt.UTC().Format(time.RFC3339), t.refused)
}

func (t *browserScanTool) close() string {
	host := t.targetHost
	if t.session != nil {
		t.session.Close()
		t.session = nil
	}
	if t.proxy != nil {
		_ = t.proxy.Close()
		t.proxy = nil
	}
	if t.release != nil {
		t.release()
		t.release = nil
	}
	if t.profileDir != "" {
		_ = os.RemoveAll(t.profileDir)
		t.profileDir = ""
	}
	t.targetHost, t.tabID, t.refused = "", "", 0
	if host == "" {
		return "browser_scan: no browser session open\n"
	}
	return "browser_scan: closed session for " + host + "\n"
}
