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
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"

	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

var (
	// ErrSqliApprovalRequired: the target is outside scope, or an attack action needs a person, and none is attached.
	ErrSqliApprovalRequired = errors.New("target or attack action needs approval and no approver is attached")
	// ErrSqliDenied: the user declined the SQL injection test.
	ErrSqliDenied = errors.New("the user declined this SQL injection test")
	// ErrSqliUnconfined: the OS sandbox cannot confine the test's network to the approved target.
	ErrSqliUnconfined = errors.New("SQL injection test refused: the OS sandbox cannot confine its network to the target on this host")
)

// SqliEndpoint is what sqli_check reads from the user's own settings. Scope is
// read on every call so a target added with "always allow" counts at once.
type SqliEndpoint struct {
	Scope        func() []string
	RateLimit    int
	ListenSocket func(*egress.Proxy) error
}

type sqliCheckTool struct {
	h   scannerHost
	ep  SqliEndpoint
	now func() time.Time
}

func newSqliCheckTool(h scannerHost, ep SqliEndpoint) *sqliCheckTool {
	return &sqliCheckTool{h: h, ep: ep, now: time.Now}
}

func (t *sqliCheckTool) Name() string { return "sqli_check" }
func (t *sqliCheckTool) Description() string {
	return "Test one live web parameter for SQL injection with sqlmap, & run SQL injection attacks the user is authorised to test. Sends real traffic: a target outside the user's scan scope is put to the user, & any attack action (enumeration, dump, SQL query, OS command, file read or write) asks a person again even when the target is in scope. Pass a URL with target, or a workspace-relative HTTP request file with request_file (the host reads it so cookies, headers & bodies stay out of model history). Default action detect only fingerprints the DBMS, injectable parameters & injection class at low level/risk. Full attack actions are available on request, with one thread & a rate limit, & traffic confined to the approved target. Output is saved under .sift/scans/ in the workspace."
}
func (t *sqliCheckTool) ReadOnly() bool { return false }
func (t *sqliCheckTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "target": { "type": "string", "description": "One http(s) URL. Required unless request_file is set." },
    "request_file": { "type": "string", "description": "Workspace-relative HTTP request file (method, path, Host header, optional headers & body). Host derives scope; its sensitive values are never echoed." },
    "data": { "type": "string", "description": "Optional request body for target (not with request_file)." },
    "action": { "type": "string", "enum": ["detect","fingerprint","current_db","current_user","hostname","privileges","dbs","tables","columns","schema","dump","dump_all","users","passwords","sql_query","os_command","file_read","file_write"], "description": "What to do (default detect). All actions except detect & fingerprint need a fresh person approval even in scope." },
    "level": { "type": "integer", "description": "sqlmap test level 1-5 (default 1)." },
    "risk": { "type": "integer", "description": "sqlmap risk 1-3 (default 1)." },
    "technique": { "type": "string", "description": "Injection techniques from BEUSTQ (default BEUSTQ)." },
    "dbms": { "type": "string", "description": "Optional DBMS hint such as mysql, postgresql, mssql, oracle or sqlite." },
    "database": { "type": "string", "description": "Optional -D database name." },
    "table": { "type": "string", "description": "Optional -T table name." },
    "columns": { "type": "string", "description": "Optional -C comma-separated column names." },
    "sql_query": { "type": "string", "description": "SQL for action sql_query." },
    "os_command": { "type": "string", "description": "Command for action os_command." },
    "file_read": { "type": "string", "description": "Remote path for action file_read." },
    "file_write": { "type": "string", "description": "Workspace-relative local file for action file_write." },
    "file_dest": { "type": "string", "description": "Remote destination path for action file_write." },
    "timeout_min": { "type": "integer", "description": "Time limit in minutes (default 10, max 60)." }
  }
}`)
}

func (t *sqliCheckTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a sqliArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("sqli_check: invalid args: %w", err)
	}
	host, targetArg, reqRel, secrets, err := t.resolveTarget(a)
	if err != nil {
		return "", fmt.Errorf("sqli_check: %w", err)
	}
	plan, err := a.plan(t.h)
	if err != nil {
		return "", fmt.Errorf("sqli_check: %w", err)
	}
	ips, err := resolveScanTarget(ctx, host)
	if err != nil {
		return "", fmt.Errorf("sqli_check: %w", err)
	}
	if !t.h.sb.Enforce() || !sandbox.Available() || !sandbox.EgressSupported() {
		return "", fmt.Errorf("sqli_check: %w", ErrSqliUnconfined)
	}
	release, err := t.authorise(ctx, host, ips, plan)
	if err != nil {
		return "", fmt.Errorf("sqli_check: %w", err)
	}
	defer release()
	res, refused, err := t.run(ctx, host, targetArg, reqRel, plan, clampTimeout(a.TimeoutMin*60, 10*60, 60*60))
	if err != nil {
		return "", fmt.Errorf("sqli_check: %w", err)
	}
	out := sanitizeRequestOutput(res.stdout, secrets)
	if out == "" {
		out = sanitizeRequestOutput([]byte(res.stderr), secrets)
	}
	if strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("sqli_check: %w: sqlmap produced no output", ErrScannerOutput)
	}
	saved := t.save(ctx, []byte(out+"\n"), host)
	return capRender(renderSqli(host, ips, plan, out, saved, refused)), nil
}

// resolveTarget picks the one target from target or request_file and validates
// that both name the same host when both are given.
func (t *sqliCheckTool) resolveTarget(a sqliArgs) (host, targetArg, reqRel string, secrets []string, err error) {
	hasTarget := strings.TrimSpace(a.Target) != ""
	hasReq := strings.TrimSpace(a.RequestFile) != ""
	if !hasTarget && !hasReq {
		return "", "", "", nil, fmt.Errorf("%w: give target or request_file", ErrSqliRejected)
	}
	var reqHost string
	if hasReq {
		reqRel, err = t.h.confine(a.RequestFile, "")
		if err != nil {
			return "", "", "", nil, fmt.Errorf("%q: %w", a.RequestFile, err)
		}
		abs := filepath.Join(t.h.root, reqRel)
		info, statErr := os.Stat(abs)
		if statErr != nil || !info.Mode().IsRegular() {
			return "", "", "", nil, fmt.Errorf("%w: request_file %q is not a regular file", ErrSqliRejected, a.RequestFile)
		}
		if info.Size() > httpRequestFileMax {
			return "", "", "", nil, fmt.Errorf("%w: request_file is larger than 2MB", ErrSqliRejected)
		}
		raw, readErr := os.ReadFile(abs)
		if readErr != nil {
			return "", "", "", nil, fmt.Errorf("read request_file %q: %w", a.RequestFile, readErr)
		}
		req, parseErr := parseSqliRequest(raw)
		if parseErr != nil {
			return "", "", "", nil, parseErr
		}
		reqHost, secrets = req.host, req.secrets
	}
	if hasTarget {
		target, parseErr := parseScanTarget(a.Target)
		if parseErr != nil {
			return "", "", "", nil, parseErr
		}
		if !strings.Contains(a.Target, "://") {
			return "", "", "", nil, fmt.Errorf("%w: target must be one http(s) URL, got %q", ErrSqliRejected, a.Target)
		}
		if reqHost != "" && target.host != reqHost {
			return "", "", "", nil, fmt.Errorf("%w: target host %q does not match request_file Host %q", ErrSqliRejected, target.host, reqHost)
		}
		return target.host, target.arg, reqRel, secrets, nil
	}
	return reqHost, "", reqRel, secrets, nil
}

func (t *sqliCheckTool) authorise(ctx context.Context, host string, ips []net.IP, plan sqliPlan) (func(), error) {
	scope := scopeOf(t.ep.Scope)
	action := ""
	if plan.attack {
		action = plan.label
	}
	return authoriseScan(ctx, scanAuth{scanner: "sqli_check", cli: "sqli", required: ErrSqliApprovalRequired, denied: ErrSqliDenied,
		h: t.h, fresh: plan.attack, action: action}, scope, t.rateLimit(), host, ips, plan.profile())
}

func (t *sqliCheckTool) rateLimit() int {
	return clampRate(t.ep.RateLimit, 5, 100)
}

// run starts a proxy that admits only host & runs sqlmap in the sandbox with
// its network routed through that proxy alone.
func (t *sqliCheckTool) run(ctx context.Context, host, targetArg, reqRel string, plan sqliPlan, timeout time.Duration) (scannerResult, []string, error) {
	upstream := httpproxy.FromEnvironment().ProxyFunc()
	p, err := egress.Start(egress.Policy{Allow: []string{host}}, egress.Options{
		AllowLocalDestinations: true,
		Upstream:               func(r *http.Request) (*url.URL, error) { return upstream(r.URL) },
	})
	if err != nil {
		return scannerResult{}, nil, fmt.Errorf("%w: scope proxy: %w", ErrSqliUnconfined, err)
	}
	defer p.Close()
	if sandbox.EgressNeedsSocket() {
		err := ErrSqliUnconfined
		if t.ep.ListenSocket != nil {
			err = t.ep.ListenSocket(p)
		}
		if err != nil {
			return scannerResult{}, nil, fmt.Errorf("%w: scope proxy socket: %w", ErrSqliUnconfined, err)
		}
	}
	state, spec, cleanup, err := t.h.stateDir("sift-sqli-")
	if err != nil {
		return scannerResult{}, nil, err
	}
	defer cleanup()
	spec.Network, spec.Egress = true, p
	token := egress.NewToken()
	env := append(p.Env(token), "HOME="+state, "XDG_CONFIG_HOME="+state, "XDG_DATA_HOME="+state, "XDG_CACHE_HOME="+state)
	args := []string{
		"--batch", "--disable-coloring",
		"--output-dir", state,
		"--level", strconv.Itoa(plan.level),
		"--risk", strconv.Itoa(plan.risk),
		"--technique", plan.technique,
		"--threads", "1", "--timeout", "10", "--retries", "1",
		"--delay", sqliRateDelay(t.rateLimit()),
		"--proxy", "http://" + token + "@" + p.Addr(),
	}
	if reqRel != "" {
		args = append(args, "-r", reqRel)
	} else {
		args = append(args, "-u", targetArg)
	}
	if plan.data != "" {
		args = append(args, "--data", plan.data)
	}
	args = append(args, plan.flags...)
	res, err := t.h.runUnder(ctx, spec, "sqlmap", args, env, timeout)
	refused := p.Refusals(token)
	if err != nil {
		return res, refused, err
	}
	if res.exitCode != 0 {
		return res, refused, fmt.Errorf("sqlmap exited %d: %s", res.exitCode, tailLines(res.stderr, 8))
	}
	return res, refused, nil
}

func (t *sqliCheckTool) save(ctx context.Context, out []byte, subject string) string {
	if len(strings.TrimSpace(string(out))) == 0 {
		return ""
	}
	rel := filepath.Join(".sift", "scans", "sqli-"+t.now().UTC().Format("20060102T150405Z")+".txt")
	abs := filepath.Join(t.h.root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return ""
	}
	if err := os.WriteFile(abs, out, 0o600); err != nil {
		return ""
	}
	t.h.ledger().artifactFor(ctx, "sqli_check", subject, rel, out)
	return filepath.ToSlash(rel)
}

func renderSqli(host string, ips []net.IP, plan sqliPlan, out, saved string, refused []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "sqli_check on %s (%s): %s, level %d, risk %d\n", host, strings.Join(addressList(ips), ", "), plan.label, plan.level, plan.risk)
	b.WriteString(out)
	if !strings.HasSuffix(out, "\n") {
		b.WriteString("\n")
	}
	if saved != "" {
		b.WriteString("Full results: " + saved + "\n")
	}
	if len(refused) > 0 {
		b.WriteString("[host] The scope proxy refused: " + strings.Join(refused, ", ") + ". The test reaches only the approved target.\n")
	}
	return b.String()
}

// SqliStatus is what doctor & the CLI report about the local sqlmap install.
type SqliStatus struct {
	Path, Version string
}

// ProbeSqli finds sqlmap & reads its version without sending traffic.
func ProbeSqli(ctx context.Context) SqliStatus {
	var st SqliStatus
	path, err := exec.LookPath("sqlmap")
	if err != nil {
		return st
	}
	st.Path = path
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(vctx, path, "--version").CombinedOutput()
	if v := strings.TrimSpace(firstLine(string(out))); v != "" {
		st.Version = v
	}
	return st
}

func firstLine(s string) string {
	for line := range strings.SplitSeq(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}
