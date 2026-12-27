package sift

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"reasonix/internal/base/secrets"
)

var (
	// ErrOOBDisabled means [sift.oob] listen_addr is unset, so no callback listener is opened.
	ErrOOBDisabled = errors.New("oob_probe is disabled: set [sift.oob] listen_addr in your user config")
	// ErrOOBConfig means the OOB listener configuration is invalid.
	ErrOOBConfig = errors.New("oob_probe configuration is invalid")
	// ErrOOBRejected means the OOB arguments were refused before any state changed.
	ErrOOBRejected = errors.New("oob_probe arguments rejected")
	// ErrOOBUnknownToken means the probe token is not one this workspace created.
	ErrOOBUnknownToken = errors.New("oob_probe token is not known in this workspace")
)

const (
	oobProbeMaxPerWorkspace = 128
	oobInteractionsPerProbe = 64
	oobBodyPreview          = 256
	oobBodyDrain            = 32 << 10
	oobQueryPreview         = 512
	oobWaitDefaultSec       = 15
	oobWaitMaxSec           = 60
)

var oobTokenRe = regexp.MustCompile(`^oob_[0-9a-f]{32}$`)

// OOBConfig is [sift.oob] as the tool reads it on each call.
type OOBConfig struct {
	ListenAddr    string
	PublicBaseURL string
}

// OOBEndpoint reads the user-only OOB settings at call time.
type OOBEndpoint struct {
	Config func() OOBConfig
}

func (e OOBEndpoint) get() OOBConfig {
	if e.Config == nil {
		return OOBConfig{}
	}
	return e.Config()
}

type oobInteraction struct {
	ID         int    `json:"id"`
	Time       string `json:"time"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Query      string `json:"query,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
	Body       string `json:"body,omitempty"`
	BodyBytes  int    `json:"body_bytes,omitempty"`
}

type oobProbe struct {
	Token        string `json:"token"`
	Label        string `json:"label"`
	CallbackURL  string `json:"callback_url"`
	Owner        string `json:"-"`
	CreatedAt    string `json:"created_at"`
	interactions []oobInteraction
	nextID       int
}

type oobHub struct {
	addr   string
	base   string
	ln     net.Listener
	srv    *http.Server
	mu     sync.Mutex
	probes map[string]*oobProbe
}

var oobHubs sync.Map // listen addr -> *oobHub

func getOOBHub(addr, publicBase string) (*oobHub, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, ErrOOBDisabled
	}
	if existing, ok := oobHubs.Load(addr); ok {
		h := existing.(*oobHub)
		return h, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: listen %q: %v", ErrOOBConfig, addr, err)
	}
	base := strings.TrimSpace(publicBase)
	if base == "" {
		host, port, splitErr := net.SplitHostPort(ln.Addr().String())
		if splitErr == nil && isLoopbackHost(host) {
			base = "http://" + net.JoinHostPort(host, port)
		} else {
			_ = ln.Close()
			return nil, fmt.Errorf("%w: public_base_url is required when listen_addr is not loopback", ErrOOBConfig)
		}
	}
	normalized, err := normalizeOOBBase(base)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	h := &oobHub{addr: ln.Addr().String(), base: normalized, ln: ln, probes: map[string]*oobProbe{}}
	// The actual listener address may differ when :0 was configured; a loopback
	// auto base already used the bound port.
	h.srv = &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	go func() { _ = h.srv.Serve(ln) }()
	actual, loaded := oobHubs.LoadOrStore(addr, h)
	if loaded {
		_ = h.srv.Close()
		_ = ln.Close()
		return actual.(*oobHub), nil
	}
	return h, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func normalizeOOBBase(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("%w: public_base_url must be an http(s) URL without userinfo", ErrOOBConfig)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("%w: public_base_url must not contain a query or fragment", ErrOOBConfig)
	}
	return strings.TrimRight(raw, "/"), nil
}

func (h *oobHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := extractOOBToken(r)
	if token == "" {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, oobBodyDrain))
	read := len(body)
	preview := ""
	if len(body) > 0 {
		preview = oneLine(secrets.Redact(string(body)), oobBodyPreview)
	}
	h.mu.Lock()
	p := h.probes[token]
	ok := p != nil
	if ok {
		if len(p.interactions) >= oobInteractionsPerProbe {
			p.interactions = p.interactions[len(p.interactions)-oobInteractionsPerProbe+1:]
		}
		p.nextID++
		path := secrets.Redact(strings.ReplaceAll(r.URL.Path, token, "<token>"))
		query := secrets.Redact(strings.ReplaceAll(r.URL.RawQuery, token, "<token>"))
		p.interactions = append(p.interactions, oobInteraction{
			ID: p.nextID, Time: time.Now().UTC().Format(time.RFC3339),
			Method: r.Method, Path: oneLine(path, 256), Query: oneLine(query, oobQueryPreview),
			RemoteAddr: oneLine(secrets.Redact(r.RemoteAddr), 64), UserAgent: oneLine(secrets.Redact(r.UserAgent()), 160),
			Body: preview, BodyBytes: read,
		})
	}
	h.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func extractOOBToken(r *http.Request) string {
	for _, seg := range strings.Split(r.URL.Path, "/") {
		if oobTokenRe.MatchString(seg) {
			return seg
		}
	}
	for _, v := range r.URL.Query()["token"] {
		if oobTokenRe.MatchString(v) {
			return v
		}
	}
	return ""
}

type oobProbeTool struct {
	root string
	ep   OOBEndpoint
	now  func() time.Time
}

func newOOBProbeTool(root string, ep OOBEndpoint) *oobProbeTool {
	return &oobProbeTool{root: root, ep: ep, now: time.Now}
}

func (*oobProbeTool) Name() string   { return "oob_probe" }
func (*oobProbeTool) ReadOnly() bool { return false }
func (*oobProbeTool) Description() string {
	return "Host-owned out-of-band interaction receiver for blind SSRF, XXE, blind RCE and blind injection. Requires user-only [sift.oob] listen_addr (and public_base_url when the listener is not loopback); nothing opens a port until configured. Actions: create (label -> token + callback_url); list; check (token, optional since_id; returns recorded callbacks); wait (token, timeout_sec; waits for a callback); clear (token optional; removes probes this workspace created); status. Output callbacks are recorded, redacted, bounded data; the listener never executes or forwards anything and only answers 204 to a valid token."
}
func (*oobProbeTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["create", "list", "check", "wait", "clear", "status"] },
    "label": { "type": "string", "description": "Short purpose label for create (e.g. ssrf-avatar, xxe-invoice)." },
    "token": { "type": "string", "description": "Probe token from create." },
    "since_id": { "type": "integer", "description": "check/wait: only return interactions with id greater than this." },
    "timeout_sec": { "type": "integer", "description": "wait: seconds to wait (default 15, max 60)." }
  }
}`)
}

type oobProbeArgs struct {
	Action     string `json:"action"`
	Label      string `json:"label"`
	Token      string `json:"token"`
	SinceID    int    `json:"since_id"`
	TimeoutSec int    `json:"timeout_sec"`
}

func (t *oobProbeTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a oobProbeArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("oob_probe: invalid args: %w", err)
	}
	cfg := t.ep.get()
	hub, err := getOOBHub(cfg.ListenAddr, cfg.PublicBaseURL)
	if err != nil {
		return "", fmt.Errorf("oob_probe: %w", err)
	}
	base := hub.base
	if strings.TrimSpace(cfg.PublicBaseURL) != "" {
		normalized, err := normalizeOOBBase(cfg.PublicBaseURL)
		if err != nil {
			return "", fmt.Errorf("oob_probe: %w", err)
		}
		base = normalized
	}
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "create":
		return t.create(hub, base, a)
	case "list":
		return t.list(hub)
	case "check":
		return t.check(ctx, hub, a, false, 0)
	case "wait":
		timeout := clampTimeout(a.TimeoutSec, oobWaitDefaultSec, oobWaitMaxSec)
		return t.check(ctx, hub, a, true, timeout)
	case "clear":
		return t.clear(hub, a)
	case "status":
		return t.status(hub, base)
	default:
		return "", fmt.Errorf("%w: action must be create, list, check, wait, clear, or status", ErrOOBRejected)
	}
}

func (t *oobProbeTool) create(hub *oobHub, base string, a oobProbeArgs) (string, error) {
	label := oneLine(strings.TrimSpace(a.Label), 64)
	if label == "" {
		label = "probe"
	}
	hub.mu.Lock()
	defer hub.mu.Unlock()
	count := 0
	for _, p := range hub.probes {
		if p.Owner == t.root {
			count++
		}
	}
	if count >= oobProbeMaxPerWorkspace {
		return "", fmt.Errorf("%w: workspace already holds %d OOB probes; clear old ones first", ErrOOBRejected, oobProbeMaxPerWorkspace)
	}
	var token string
	for {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		token = "oob_" + hex.EncodeToString(b[:])
		if hub.probes[token] == nil {
			break
		}
	}
	p := &oobProbe{
		Token: token, Label: label, CallbackURL: base + "/oob/" + token,
		Owner: t.root, CreatedAt: t.now().UTC().Format(time.RFC3339),
	}
	hub.probes[token] = p
	return fmt.Sprintf("token=%s\ncallback_url=%s\nlabel=%s\ncreated_at=%s\nnote: embed callback_url in the tested parameter and poll with check/wait; the listener records callbacks addressed to this token only\n",
		p.Token, p.CallbackURL, p.Label, p.CreatedAt), nil
}

func (t *oobProbeTool) ownedLocked(hub *oobHub, token string) *oobProbe {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil
	}
	p := hub.probes[token]
	if p == nil || p.Owner != t.root {
		return nil
	}
	return p
}

func (t *oobProbeTool) list(hub *oobHub) (string, error) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	var probes []*oobProbe
	for _, p := range hub.probes {
		if p.Owner == t.root {
			probes = append(probes, p)
		}
	}
	if len(probes) == 0 {
		return "oob probes: none\n", nil
	}
	sortOOBProbes(probes)
	var b strings.Builder
	fmt.Fprintf(&b, "oob probes: %d\n", len(probes))
	for _, p := range probes {
		fmt.Fprintf(&b, "- token=%s label=%q callbacks=%d callback_url=%s\n", p.Token, p.Label, len(p.interactions), p.CallbackURL)
	}
	return b.String(), nil
}

func sortOOBProbes(probes []*oobProbe) {
	for i := 1; i < len(probes); i++ {
		for j := i; j > 0 && probes[j].CreatedAt < probes[j-1].CreatedAt; j-- {
			probes[j], probes[j-1] = probes[j-1], probes[j]
		}
	}
}

func (t *oobProbeTool) check(ctx context.Context, hub *oobHub, a oobProbeArgs, wait bool, timeout time.Duration) (string, error) {
	token := strings.TrimSpace(a.Token)
	if token == "" {
		return "", fmt.Errorf("%w: token is required for check/wait", ErrOOBRejected)
	}
	if !oobTokenRe.MatchString(token) {
		return "", fmt.Errorf("%w: token %q is not an oob_probe token", ErrOOBRejected, token)
	}
	deadline := time.Now().Add(timeout)
	for {
		hub.mu.Lock()
		p := t.ownedLocked(hub, token)
		if p == nil {
			hub.mu.Unlock()
			return "", fmt.Errorf("%w: %s", ErrOOBUnknownToken, token)
		}
		var got []oobInteraction
		for _, it := range p.interactions {
			if it.ID > a.SinceID {
				got = append(got, it)
			}
		}
		hub.mu.Unlock()
		if len(got) > 0 || !wait {
			return renderOOBInteractions(token, got, a.SinceID, wait, timeout), nil
		}
		if time.Now().After(deadline) {
			return fmt.Sprintf("oob_probe %s: no callbacks within %s (since_id=%d)\n", token, timeout, a.SinceID), nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func renderOOBInteractions(token string, got []oobInteraction, since int, waited bool, timeout time.Duration) string {
	var b strings.Builder
	if len(got) == 0 {
		fmt.Fprintf(&b, "oob_probe %s: no callbacks yet (since_id=%d)\n", token, since)
		return b.String()
	}
	fmt.Fprintf(&b, "oob_probe %s: %d callback(s) (since_id=%d)\n", token, len(got), since)
	for _, it := range got {
		fmt.Fprintf(&b, "- #%d %s %s %s", it.ID, it.Time, it.Method, it.Path)
		if it.Query != "" {
			b.WriteString("?" + it.Query)
		}
		if it.RemoteAddr != "" {
			b.WriteString(" from=" + it.RemoteAddr)
		}
		if it.BodyBytes > 0 {
			fmt.Fprintf(&b, " body_bytes=%d", it.BodyBytes)
		}
		b.WriteString("\n")
		if it.UserAgent != "" {
			fmt.Fprintf(&b, "  user_agent=%q\n", it.UserAgent)
		}
		if it.Body != "" {
			fmt.Fprintf(&b, "  body_preview=%q\n", it.Body)
		}
	}
	if waited {
		fmt.Fprintf(&b, "wait_timeout=%s\n", timeout)
	}
	return b.String()
}

func (t *oobProbeTool) clear(hub *oobHub, a oobProbeArgs) (string, error) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	token := strings.TrimSpace(a.Token)
	if token != "" {
		if !oobTokenRe.MatchString(token) {
			return "", fmt.Errorf("%w: token %q is not an oob_probe token", ErrOOBRejected, token)
		}
		p := t.ownedLocked(hub, token)
		if p == nil {
			return "", fmt.Errorf("%w: %s", ErrOOBUnknownToken, token)
		}
		delete(hub.probes, token)
		return "oob probe cleared: " + token + "\n", nil
	}
	n := 0
	for tok, p := range hub.probes {
		if p.Owner == t.root {
			delete(hub.probes, tok)
			n++
		}
	}
	return fmt.Sprintf("oob probes cleared: %d\n", n), nil
}

func (t *oobProbeTool) status(hub *oobHub, base string) (string, error) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	n, callbacks := 0, 0
	for _, p := range hub.probes {
		if p.Owner == t.root {
			n++
			callbacks += len(p.interactions)
		}
	}
	return fmt.Sprintf("oob_probe: listen=%s public_base_url=%s workspace_probes=%d callbacks=%d\n", hub.addr, base, n, callbacks), nil
}

// closeOOBHub stops a listener this process opened (tests and shutdown).
func closeOOBHub(addr string) {
	if v, ok := oobHubs.LoadAndDelete(strings.TrimSpace(addr)); ok {
		h := v.(*oobHub)
		_ = h.srv.Close()
		_ = h.ln.Close()
	}
}
