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
	// ErrSubfinderApprovalRequired means the target domain is outside scope and no approver is attached.
	ErrSubfinderApprovalRequired = errors.New("target domain is outside the osint scope and no approver is attached")
	// ErrSubfinderDenied means the user declined running subfinder on the target.
	ErrSubfinderDenied = errors.New("the user declined running subfinder on this target")
	// ErrSubfinderUnconfined means the OS sandbox cannot confine subfinder's egress to passive OSINT APIs.
	ErrSubfinderUnconfined = errors.New("subfinder refused: the OS sandbox cannot confine its network to passive OSINT APIs on this host")
)

// subfinderPassiveAllowlist bounds subfinder's egress proxy to well-known passive
// subdomain intelligence APIs; local, private, link-local and metadata addresses
// remain blocked by default.
var subfinderPassiveAllowlist = []string{
	"crt.sh",
	"api.certspotter.com",
	"api.hackertarget.com",
	"rapiddns.io",
	"otx.alienvault.com",
	"urlscan.io",
	"web.archive.org",
	"dns.bufferover.run",
	"jldc.me",
	"api.subdomain.center",
	"api.shodan.io",
	"search.censys.io",
	"api.securitytrails.com",
	"api.github.com",
	"api.virustotal.com",
	"api.threatminer.org",
	"api.threatcrowd.org",
	"subdomains.whoisxmlapi.com",
	"api.fullhunt.io",
	"api.binaryedge.io",
	"api.fofa.info",
	"hunter.io",
	"api.hunter.io",
	"api.chaos.projectdiscovery.io",
	"dns.projectdiscovery.io",
	"api.dnsdb.info",
	"columbus.elmasy.com",
	"api.netlas.io",
	"api.quake.360.net",
}

var subfinderSourceRe = regexp.MustCompile(`^[a-z0-9_]+(,[a-z0-9_]+)*$`)

const (
	subfinderMaxResultsDef = 200
	subfinderMaxResultsCap = 1000
)

type subfinderScanTool struct {
	h      scannerHost
	ep     OsintEndpoint
	now    func() time.Time
	runBin func(ctx context.Context, bin string, args []string, timeout time.Duration) (scannerResult, error)
}

func newSubfinderScanTool(h scannerHost, ep OsintEndpoint) *subfinderScanTool {
	return &subfinderScanTool{h: h, ep: ep, now: time.Now}
}

func (*subfinderScanTool) Name() string   { return "subfinder_scan" }
func (*subfinderScanTool) ReadOnly() bool { return false }
func (*subfinderScanTool) Description() string {
	return "Run ProjectDiscovery subfinder for passive subdomain discovery on one authorised domain (never brute-forces DNS). Requires subfinder on PATH and an in-scope or user-approved domain under [sift.osint]. Saves full JSONL output under .sift/scans/ and records evidence in the engagement ledger; returns deduplicated, sorted subdomains and per-source counts."
}

func (*subfinderScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["domain"],
  "properties": {
    "domain": { "type": "string", "description": "One root domain name (e.g. example.com)." },
    "sources": { "type": "string", "description": "Optional comma-separated passive sources (e.g. crtsh,hackertarget,rapiddns)." },
    "all_sources": { "type": "boolean", "description": "Use all non-keyed/configured passive sources (default false)." },
    "max_results": { "type": "integer", "description": "Subdomains to display in output (default 200, max 1000); full JSONL is saved to disk." },
    "timeout_sec": { "type": "integer", "description": "Time limit in seconds (default 120, max 300)." }
  }
}`)
}

type subfinderArgs struct {
	Domain     string `json:"domain"`
	Sources    string `json:"sources"`
	AllSources bool   `json:"all_sources"`
	MaxResults int    `json:"max_results"`
	TimeoutSec int    `json:"timeout_sec"`
}

func (t *subfinderScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a subfinderArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("subfinder_scan: invalid args: %w", err)
	}
	domain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(a.Domain, ".")))
	if net.ParseIP(domain) != nil || !netProbeDomain.MatchString(domain) {
		return "", fmt.Errorf("subfinder_scan: %w: domain must be a valid root domain name, got %q", ErrScanRejected, a.Domain)
	}
	if a.Sources != "" && !subfinderSourceRe.MatchString(strings.ToLower(strings.TrimSpace(a.Sources))) {
		return "", fmt.Errorf("subfinder_scan: %w: sources must be a comma-separated list of source names", ErrScanRejected)
	}
	maxRes := a.MaxResults
	if maxRes <= 0 {
		maxRes = subfinderMaxResultsDef
	} else if maxRes > subfinderMaxResultsCap {
		maxRes = subfinderMaxResultsCap
	}
	timeout := clampTimeout(a.TimeoutSec, 120, 300)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var scope []string
	if t.ep.Scope != nil {
		scope = t.ep.Scope()
	}
	rate := t.ep.RateLimit
	if rate <= 0 {
		rate = 10
	}
	release, err := authoriseScan(ctx, scanAuth{
		scanner: "subfinder_scan", cli: "osint",
		required: ErrSubfinderApprovalRequired, denied: ErrSubfinderDenied,
		h: t.h, action: "passive subdomain enumeration via subfinder",
	}, scope, rate, domain, nil, "passive")
	if err != nil {
		return "", fmt.Errorf("subfinder_scan: %w", err)
	}
	defer release()

	args := buildSubfinderArgs(domain, a, rate)
	res, err := t.execSubfinder(ctx, args, timeout)
	if err != nil {
		return "", fmt.Errorf("subfinder_scan: %w", err)
	}

	saved := ""
	if len(res.stdout) > 0 {
		dir := filepath.Join(t.h.root, ".sift", "scans")
		if mkErr := os.MkdirAll(dir, 0o700); mkErr == nil {
			name := fmt.Sprintf("subfinder-%s.jsonl", t.now().UTC().Format("20060102-150405.000"))
			full := filepath.Join(dir, name)
			if wErr := os.WriteFile(full, res.stdout, 0o600); wErr == nil {
				saved = filepath.ToSlash(filepath.Join(".sift", "scans", name))
				t.h.ledger().artifactFor(ctx, "subfinder_scan", domain, saved, res.stdout)
			}
		}
	}

	out := parseSubfinderJSONL(domain, res.stdout, maxRes)
	if saved != "" {
		out += fmt.Sprintf("\nSaved JSONL: %s\n", saved)
	}
	if res.exitCode != 0 && res.stderr != "" {
		out += fmt.Sprintf("stderr: %s\n", stderrTail(res.stderr))
	}
	return capRender(out), nil
}

func buildSubfinderArgs(domain string, a subfinderArgs, rate int) []string {
	args := []string{"-d", domain, "-silent", "-json", "-rl", strconv.Itoa(rate), "-timeout", "15"}
	if a.AllSources {
		args = append(args, "-all")
	}
	if s := strings.ToLower(strings.TrimSpace(a.Sources)); s != "" {
		args = append(args, "-sources", s)
	}
	return args
}

func (t *subfinderScanTool) execSubfinder(ctx context.Context, args []string, timeout time.Duration) (scannerResult, error) {
	if t.runBin != nil {
		return t.runBin(ctx, "subfinder", args, timeout)
	}
	if !sandbox.Available() || !sandbox.EgressSupported() {
		return scannerResult{}, ErrSubfinderUnconfined
	}
	upstream := httpproxy.FromEnvironment().ProxyFunc()
	p, err := egress.Start(egress.Policy{Allow: subfinderPassiveAllowlist}, egress.Options{
		Upstream: func(r *http.Request) (*url.URL, error) { return upstream(r.URL) },
	})
	if err != nil {
		return scannerResult{}, fmt.Errorf("%w: egress proxy: %w", ErrSubfinderUnconfined, err)
	}
	defer p.Close()
	if sandbox.EgressNeedsSocket() {
		err := ErrSubfinderUnconfined
		if t.ep.ListenSocket != nil {
			err = t.ep.ListenSocket(p)
		}
		if err != nil {
			return scannerResult{}, fmt.Errorf("%w: egress proxy socket: %w", ErrSubfinderUnconfined, err)
		}
	}

	state, spec, cleanup, err := t.h.stateDir("sift-subfinder-")
	if err != nil {
		return scannerResult{}, err
	}
	defer cleanup()
	spec.Network, spec.Egress = true, p
	spec.WriteRoots = append(slices.Clone(spec.WriteRoots), state)
	if !sandbox.AvailableFor(spec) {
		return scannerResult{}, ErrSubfinderUnconfined
	}
	env := append(p.Env(egress.NewToken()),
		"HOME="+state,
		"XDG_CONFIG_HOME="+state,
		"XDG_DATA_HOME="+state,
		"XDG_CACHE_HOME="+state,
	)
	return t.h.runUnder(ctx, spec, "subfinder", args, env, timeout)
}

func parseSubfinderJSONL(domain string, data []byte, maxRes int) string {
	hosts := make(map[string]map[string]struct{})
	sources := make(map[string]int)
	suffix := "." + strings.ToLower(domain)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var row struct {
			Host    string   `json:"host"`
			Source  string   `json:"source"`
			Sources []string `json:"sources"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(row.Host))
		if h == "" || (h != domain && !strings.HasSuffix(h, suffix)) {
			continue
		}
		if hosts[h] == nil {
			hosts[h] = make(map[string]struct{})
		}
		if s := oneLine(row.Source, 40); s != "" {
			hosts[h][s] = struct{}{}
			sources[s]++
		}
		for _, s := range row.Sources {
			if s = oneLine(s, 40); s != "" {
				hosts[h][s] = struct{}{}
				sources[s]++
			}
		}
	}
	sorted := make([]string, 0, len(hosts))
	for h := range hosts {
		sorted = append(sorted, h)
	}
	sort.Strings(sorted)

	var b strings.Builder
	fmt.Fprintf(&b, "subfinder_scan %s: %d unique subdomains\n", domain, len(sorted))
	if len(sources) > 0 {
		b.WriteString("  sources:")
		for _, kv := range topKeyCounts(sources, 10) {
			fmt.Fprintf(&b, " %s=%d", kv.key, kv.count)
		}
		b.WriteByte('\n')
	}
	if len(sorted) == 0 {
		b.WriteString("  no subdomains returned\n")
		return b.String()
	}
	shown := sorted
	if len(shown) > maxRes {
		shown = shown[:maxRes]
	}
	b.WriteString("  subdomains:\n")
	for _, h := range shown {
		b.WriteString("    " + h + "\n")
	}
	if len(sorted) > len(shown) {
		fmt.Fprintf(&b, "  ...and %d more (see saved JSONL)\n", len(sorted)-len(shown))
	}
	return b.String()
}
