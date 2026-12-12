package sift

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"

	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

var (
	// ErrNucleiApprovalRequired: the target is outside scope and no person is attached to approve it.
	ErrNucleiApprovalRequired = errors.New("target is outside the scan scope and no approver is attached")
	// ErrNucleiDenied: the user declined scanning the target.
	ErrNucleiDenied = errors.New("the user declined scanning this target")
	// ErrNucleiUnconfined: the OS sandbox cannot confine the scan's network to the approved target.
	ErrNucleiUnconfined = errors.New("scan refused: the OS sandbox cannot confine its network to the target on this host")
	// ErrNucleiNoTemplates: no nuclei-templates directory is installed.
	ErrNucleiNoTemplates = errors.New("nuclei templates are not installed")
)

// nucleiProfiles map a profile to the template selection it adds. Every scan
// also excludes dos, fuzz, bruteforce and intrusive templates.
var nucleiProfiles = map[string][]string{
	"quick": {"-tags", "tech,exposure,misconfig"},
	"cves":  {"-tags", "cve", "-severity", "medium,high,critical"},
	"full":  nil,
}

const nucleiExcludedTags = "dos,fuzz,bruteforce,intrusive"

// NucleiEndpoint is what nuclei_scan reads from the user's own settings. Scope is
// read on every call so a target added with "always allow" counts at once.
type NucleiEndpoint struct {
	Scope     func() []string
	RateLimit int
	// TemplatesDir is the official template checkout, from ResolveNucleiTemplatesDir.
	TemplatesDir string
	// ListenSocket gives the scope proxy the Unix socket a Linux sandbox reaches it through.
	ListenSocket func(*egress.Proxy) error
}

type nucleiScanTool struct {
	h  scannerHost
	ep NucleiEndpoint
	// now stamps result files; tests pin it.
	now func() time.Time
}

func newNucleiScanTool(h scannerHost, ep NucleiEndpoint) *nucleiScanTool {
	return &nucleiScanTool{h: h, ep: ep, now: time.Now}
}

func (t *nucleiScanTool) Name() string { return "nuclei_scan" }
func (t *nucleiScanTool) Description() string {
	return "Scan one live web target with Nuclei and return de-duplicated findings by severity. Sends real traffic: a target outside the user's scan scope is put to the user, who may allow it once, for the session, or always. Profiles: quick (technology, exposures, misconfigurations), cves (known CVEs, medium and above), full (every template). dos, fuzz, bruteforce and intrusive templates never run, only HTTP templates run, redirects are not followed, and the scan's network reaches only the approved target. The full JSONL is saved under .sift/scans/ in the workspace."
}
func (t *nucleiScanTool) ReadOnly() bool { return false }
func (t *nucleiScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["target"],
  "properties": {
    "target": { "type": "string", "description": "One http(s) URL, host name, or address (optionally :port). No lists or ranges." },
    "profile": { "type": "string", "enum": ["quick", "cves", "full"], "description": "Template selection (default quick). Ignored when templates_dir is set." },
    "templates_dir": { "type": "string", "description": "Optional workspace folder of your own Nuclei templates to run instead of a profile." },
    "max_findings": { "type": "integer", "description": "Findings to list (default 50, max 500); the saved file keeps them all." },
    "timeout_min": { "type": "integer", "description": "Scan time limit in minutes (default 15, max 60)." }
  }
}`)
}

type nucleiArgs struct {
	Target       string `json:"target"`
	Profile      string `json:"profile"`
	TemplatesDir string `json:"templates_dir"`
	MaxFindings  int    `json:"max_findings"`
	TimeoutMin   int    `json:"timeout_min"`
}

func (t *nucleiScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a nucleiArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("nuclei_scan: invalid args: %w", err)
	}
	target, err := parseScanTarget(a.Target)
	if err != nil {
		return "", fmt.Errorf("nuclei_scan: %w", err)
	}
	selection, label, err := t.selection(a)
	if err != nil {
		return "", fmt.Errorf("nuclei_scan: %w", err)
	}
	ips, err := resolveScanTarget(ctx, target.host)
	if err != nil {
		return "", fmt.Errorf("nuclei_scan: %w", err)
	}
	if !t.h.sb.Enforce() || !sandbox.Available() || !sandbox.EgressSupported() {
		return "", fmt.Errorf("nuclei_scan: %w", ErrNucleiUnconfined)
	}
	if err := t.authorise(ctx, target.host, ips, label); err != nil {
		return "", fmt.Errorf("nuclei_scan: %w", err)
	}
	res, refused, err := t.run(ctx, target, selection, clampTimeout(a.TimeoutMin*60, 15*60, 60*60))
	if err != nil {
		return "", fmt.Errorf("nuclei_scan: %w", err)
	}
	findings := parseNucleiFindings(res.stdout)
	saved := t.save(res.stdout)
	return capRender(renderNucleiFindings(target.arg, label, ips, findings, clampCount(a.MaxFindings, 50, 500), saved, refused)), nil
}

// selection is the template arguments for a profile or a workspace template folder.
func (t *nucleiScanTool) selection(a nucleiArgs) ([]string, string, error) {
	if strings.TrimSpace(a.TemplatesDir) != "" {
		abs, ok := resolveConfinedPath(t.h.root, a.TemplatesDir)
		if !ok {
			return nil, "", fmt.Errorf("%q: %w", a.TemplatesDir, ErrPathOutsideWorkspace)
		}
		if info, err := os.Stat(abs); err != nil || !info.IsDir() {
			return nil, "", fmt.Errorf("%w: templates_dir %q is not a folder", ErrNucleiRejected, a.TemplatesDir)
		}
		return []string{"-t", abs}, "templates " + a.TemplatesDir, nil
	}
	profile := strings.TrimSpace(a.Profile)
	if profile == "" {
		profile = "quick"
	}
	extra, ok := nucleiProfiles[profile]
	if !ok {
		return nil, "", fmt.Errorf("%w: unknown profile %q (quick, cves, full)", ErrNucleiRejected, profile)
	}
	dir := t.ep.TemplatesDir
	if info, err := os.Stat(dir); dir == "" || err != nil || !info.IsDir() {
		return nil, "", fmt.Errorf("%w at %q; the user can install them with: sift-code nuclei update-templates", ErrNucleiNoTemplates, dir)
	}
	return append([]string{"-t", dir}, extra...), profile, nil
}

// ResolveNucleiTemplatesDir is where nuclei keeps its templates: NUCLEI_TEMPLATES_DIR, else
// $HOME/nuclei-templates, else "" when neither is known.
func ResolveNucleiTemplatesDir(getenv func(string) string) string {
	if dir := strings.TrimSpace(getenv("NUCLEI_TEMPLATES_DIR")); dir != "" {
		return dir
	}
	if home := strings.TrimSpace(getenv("HOME")); home != "" {
		return filepath.Join(home, "nuclei-templates")
	}
	return ""
}

// authorise passes a target the user's scope covers, and puts any other to a person.
func (t *nucleiScanTool) authorise(ctx context.Context, host string, ips []net.IP, profile string) error {
	var scope []string
	if t.ep.Scope != nil {
		scope = t.ep.Scope()
	}
	if scopeCovers(scope, host, ips) {
		return nil
	}
	approver, ok := tool.ActiveScanApproverFrom(ctx)
	if !ok {
		return fmt.Errorf("%w: %s; the user can add it with: sift-code nuclei scope add %s", ErrNucleiApprovalRequired, host, host)
	}
	allow, err := approver.ApproveActiveScan(ctx, tool.ActiveScanRequest{
		Scanner: "nuclei_scan", Target: host, Addresses: addressList(ips), Profile: profile, RateLimit: t.rateLimit()})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNucleiDenied, err)
	}
	if !allow {
		return fmt.Errorf("%w: %s", ErrNucleiDenied, host)
	}
	return nil
}

func (t *nucleiScanTool) rateLimit() int {
	switch {
	case t.ep.RateLimit <= 0:
		return 50
	case t.ep.RateLimit > 500:
		return 500
	}
	return t.ep.RateLimit
}

// run starts a proxy that admits only target's host and runs nuclei in the
// sandbox with its network routed through that proxy alone.
func (t *nucleiScanTool) run(ctx context.Context, target scanTarget, selection []string, timeout time.Duration) (scannerResult, []string, error) {
	upstream := httpproxy.FromEnvironment().ProxyFunc()
	p, err := egress.Start(egress.Policy{Allow: []string{target.host}}, egress.Options{
		Upstream: func(r *http.Request) (*url.URL, error) { return upstream(r.URL) },
	})
	if err != nil {
		return scannerResult{}, nil, fmt.Errorf("%w: scope proxy: %w", ErrNucleiUnconfined, err)
	}
	defer p.Close()
	if sandbox.EgressNeedsSocket() {
		err := ErrNucleiUnconfined
		if t.ep.ListenSocket != nil {
			err = t.ep.ListenSocket(p)
		}
		if err != nil {
			return scannerResult{}, nil, fmt.Errorf("%w: scope proxy socket: %w", ErrNucleiUnconfined, err)
		}
	}
	configDir, err := os.MkdirTemp("", "sift-nuclei-")
	if err != nil {
		return scannerResult{}, nil, err
	}
	defer os.RemoveAll(configDir)

	spec := t.h.sb
	spec.Network, spec.Egress = true, p
	token := egress.NewToken()
	env := append(p.Env(token), "NUCLEI_CONFIG_DIR="+configDir)
	args := append([]string{
		"-u", target.arg, "-jsonl", "-silent", "-nc", "-or", "-ot",
		"-duc", "-ni", "-dr", "-pt", "http", "-etags", nucleiExcludedTags,
		"-rl", strconv.Itoa(t.rateLimit()), "-c", "10", "-bs", "10",
		"-timeout", "10", "-retries", "1", "-mhe", "30",
		"-proxy", "http://" + token + "@" + p.Addr(),
	}, selection...)
	res, err := t.h.runUnder(ctx, spec, "nuclei", args, env, timeout)
	refused := p.Refusals(token)
	if err != nil {
		return res, refused, err
	}
	if res.exitCode != 0 {
		return res, refused, fmt.Errorf("nuclei exited %d: %s", res.exitCode, tailLines(res.stderr, 8))
	}
	return res, refused, nil
}

// save writes the scan's JSONL under .sift/scans in the workspace and returns
// its workspace-relative path, or "" when there was nothing to keep.
func (t *nucleiScanTool) save(out []byte) string {
	if len(bytes.TrimSpace(out)) == 0 {
		return ""
	}
	rel := filepath.Join(".sift", "scans", "nuclei-"+t.now().UTC().Format("20060102T150405Z")+".jsonl")
	abs := filepath.Join(t.h.root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return ""
	}
	if err := os.WriteFile(abs, out, 0o600); err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}

type nucleiFinding struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	MatchedAt   string   `json:"matched-at"`
	Host        string   `json:"host"`
	MatcherName string   `json:"matcher-name"`
	Extracted   []string `json:"extracted-results"`
}

// parseNucleiFindings reads nuclei's JSONL, de-duplicated by template, match and matcher, most severe first.
func parseNucleiFindings(out []byte) []nucleiFinding {
	var found []nucleiFinding
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var f nucleiFinding
		if json.Unmarshal(sc.Bytes(), &f) != nil || f.TemplateID == "" {
			continue
		}
		at := f.MatchedAt
		if at == "" {
			at = f.Host
		}
		key := f.TemplateID + "\x00" + at + "\x00" + f.MatcherName
		if seen[key] {
			continue
		}
		seen[key] = true
		f.MatchedAt = at
		found = append(found, f)
	}
	slices.SortStableFunc(found, func(a, b nucleiFinding) int { return severityRank(b.Info.Severity) - severityRank(a.Info.Severity) })
	return found
}

func renderNucleiFindings(target, label string, ips []net.IP, findings []nucleiFinding, limit int, saved string, refused []string) string {
	counts := map[string]int{}
	for _, f := range findings {
		counts[strings.ToLower(f.Info.Severity)]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "nuclei_scan %s on %s (%s): %d findings", label, target, strings.Join(addressList(ips), ", "), len(findings))
	var parts []string
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	if len(parts) > 0 {
		b.WriteString(" (" + strings.Join(parts, ", ") + ")")
	}
	b.WriteString("\n")
	for i, f := range findings {
		if i == limit {
			fmt.Fprintf(&b, "... %d more in the saved file\n", len(findings)-limit)
			break
		}
		fmt.Fprintf(&b, "%d. [%s] %s - %s at %s", i+1, strings.ToLower(f.Info.Severity), f.TemplateID, f.Info.Name, f.MatchedAt)
		if f.MatcherName != "" {
			b.WriteString(" (" + f.MatcherName + ")")
		}
		if len(f.Extracted) > 0 {
			b.WriteString(" extracted: " + strings.Join(f.Extracted, ", "))
		}
		b.WriteString("\n")
	}
	if saved != "" {
		b.WriteString("Full results: " + saved + "\n")
	}
	if len(refused) > 0 {
		b.WriteString("[host] The scope proxy refused: " + strings.Join(refused, ", ") + ". The scan reaches only the approved target.\n")
	}
	return b.String()
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
