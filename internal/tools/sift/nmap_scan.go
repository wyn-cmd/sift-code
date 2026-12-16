package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"reasonix/internal/safety/egress"
	"reasonix/internal/safety/sandbox"
)

var (
	// ErrNmapApprovalRequired: the target is outside scope & no person is attached to approve it.
	ErrNmapApprovalRequired = errors.New("target is outside the scan scope and no approver is attached")
	// ErrNmapDenied: the user declined scanning the target.
	ErrNmapDenied = errors.New("the user declined scanning this target")
	// ErrNmapUnconfined: the OS sandbox cannot confine the scan's filesystem on this host.
	ErrNmapUnconfined = errors.New("scan refused: the OS sandbox is unavailable, so nmap would run unconfined")
	// ErrNmapNoScripts: scripts were requested but nmap's script database is not installed.
	ErrNmapNoScripts = errors.New("nmap scripts are not installed")
	// ErrNmapVersionNeedsHostNetwork: service/version & scripts need the
	// host-network opt-in; nmap's --proxies relays only port-scan traffic,
	// so this is refused up front rather than run & return it empty.
	ErrNmapVersionNeedsHostNetwork = errors.New("nmap_scan needs the host network for service/version detection or scripts: run sift-code nmap network on, or drop service_version and scripts for a port scan alone")
)

const nmapMaxAddresses = 8

// NmapEndpoint is what nmap_scan reads from the user's own settings. Scope is
// read on every call so a target added with "always allow" counts at once.
type NmapEndpoint struct {
	Scope     func() []string
	RateLimit int
	// DataDir is nmap's data directory from ResolveNmapDataDir, or "" when none is installed.
	DataDir string
	// HostNetwork is the opt-in nmap needs for service/version detection &
	// scripts, which its own --proxies cannot relay; a plain port scan runs
	// confined through a SOCKS4 relay either way.
	HostNetwork func() bool
	// ListenSocksSocket gives the SOCKS4 relay the Unix socket a Linux
	// sandbox reaches it through, for a confined (non-host-network) scan.
	ListenSocksSocket func(*egress.Socks4Proxy) error
}

type nmapScanTool struct {
	h   scannerHost
	ep  NmapEndpoint
	now func() time.Time
}

func newNmapScanTool(h scannerHost, ep NmapEndpoint) *nmapScanTool {
	return &nmapScanTool{h: h, ep: ep, now: time.Now}
}

func (t *nmapScanTool) Name() string { return "nmap_scan" }
func (t *nmapScanTool) Description() string {
	return "Find which ports and services one live host exposes: a port scan with nmap that returns open ports, service versions and NSE script output. Run it before nuclei_scan to learn what to test. Sends real traffic: a target outside the user's scan scope is put to the user, who may allow it once, for the session, or always. It is a TCP connect scan only (no raw packets, UDP or OS detection) with no host discovery or name resolution, run against the approved addresses alone. A plain port scan runs OS-sandboxed through a SOCKS4 relay confined to the approved addresses; service_version and scripts need the user to have allowed host-network use (sift-code nmap network on), since nmap cannot relay those through a proxy. Scripts: the categories safe, default, discovery and version, or the name of a script nmap ships in one of them; dos, brute, exploit, intrusive, fuzzer, malware, external and broadcast scripts never run, and no script arguments are accepted. The full XML is saved under .sift/scans/ in the workspace."
}
func (t *nmapScanTool) ReadOnly() bool { return false }
func (t *nmapScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["target"],
  "properties": {
    "target": { "type": "string", "description": "One host name or address. No URLs, ports, lists or ranges." },
    "ports": { "type": "string", "description": "top100 (default), top1000, or a list such as 22,80,8000-8100 (at most 1024 ports)." },
    "scripts": { "type": "array", "items": { "type": "string" }, "description": "NSE categories (safe, default, discovery, version) or names of scripts nmap ships in them, e.g. http-title, ssl-cert." },
    "service_version": { "type": "boolean", "description": "Probe open ports for service and version (nmap -sV, light intensity)." },
    "timeout_min": { "type": "integer", "description": "Scan time limit in minutes (default 10, max 30)." }
  }
}`)
}

type nmapArgs struct {
	Target         string   `json:"target"`
	Ports          string   `json:"ports"`
	Scripts        []string `json:"scripts"`
	ServiceVersion bool     `json:"service_version"`
	TimeoutMin     int      `json:"timeout_min"`
}

func (t *nmapScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a nmapArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("nmap_scan: invalid args: %w", err)
	}
	target, err := parseScanTarget(a.Target)
	if err != nil || target.arg != target.host {
		return "", fmt.Errorf("nmap_scan: %w: target must be one host name or address, got %q", ErrNmapRejected, a.Target)
	}
	portArgs, portLabel, err := parseNmapPorts(a.Ports)
	if err != nil {
		return "", fmt.Errorf("nmap_scan: %w", err)
	}
	dataDir := t.ep.DataDir
	script, scriptLabel, err := nmapScriptSelection(a.Scripts, dataDir)
	if err != nil {
		return "", fmt.Errorf("nmap_scan: %w", err)
	}
	ips, err := resolveScanTarget(ctx, target.host)
	if err != nil {
		return "", fmt.Errorf("nmap_scan: %w", err)
	}
	if len(ips) > nmapMaxAddresses {
		return "", fmt.Errorf("nmap_scan: %w: %s resolves to %d addresses, at most %d", ErrNmapRejected, target.host, len(ips), nmapMaxAddresses)
	}
	hostNetwork := t.ep.HostNetwork != nil && t.ep.HostNetwork()
	needsHostNetwork := a.ServiceVersion || script != ""
	if needsHostNetwork && !hostNetwork {
		return "", fmt.Errorf("nmap_scan: %w", ErrNmapVersionNeedsHostNetwork)
	}
	if !t.h.sb.Enforce() || !sandbox.Available() {
		return "", fmt.Errorf("nmap_scan: %w", ErrNmapUnconfined)
	}
	label := strings.Join(nonEmpty(portLabel, scriptLabel, ifTrue(a.ServiceVersion, "service versions")), ", ")
	release, err := t.authorise(ctx, target.host, ips, label)
	if err != nil {
		return "", fmt.Errorf("nmap_scan: %w", err)
	}
	defer release()
	scanIPs := nmapTargets(ips)
	args := append(portArgs, scanIPs.args...)
	if script != "" {
		args = append(args, "--script", script)
	}
	if a.ServiceVersion {
		args = append(args, "-sV", "--version-intensity", "2")
	}
	timeout := clampTimeout(a.TimeoutMin*60, 10*60, 30*60)
	var res scannerResult
	var refused []string
	if hostNetwork {
		res, err = t.runHostNetwork(ctx, args, dataDir, timeout)
	} else {
		res, refused, err = t.runConfined(ctx, args, dataDir, timeout, scanIPs.allow)
	}
	if err != nil {
		return "", fmt.Errorf("nmap_scan: %w", err)
	}
	run, err := parseNmapXML(res.stdout)
	if err != nil {
		return "", fmt.Errorf("nmap_scan: %w", err)
	}
	return capRender(renderNmap(run, target.arg, label, scanIPs.ips, t.save(ctx, res.stdout, target.host), refused)), nil
}

func (t *nmapScanTool) authorise(ctx context.Context, host string, ips []net.IP, label string) (func(), error) {
	scope := scopeOf(t.ep.Scope)
	return authoriseScan(ctx, scanAuth{scanner: "nmap_scan", cli: "nmap", required: ErrNmapApprovalRequired, denied: ErrNmapDenied, h: t.h},
		scope, t.rateLimit(), host, ips, label)
}

func (t *nmapScanTool) rateLimit() int {
	return clampRate(t.ep.RateLimit, 100, 1000)
}

// nmapTargetSet is the addresses nmap is handed, the proxy allow list, & the
// address-family flag. IPv4 is preferred; nmap cannot mix families in one run.
type nmapTargetSet struct {
	ips   []net.IP
	allow []string
	args  []string
}

func nmapTargets(ips []net.IP) nmapTargetSet {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	set := nmapTargetSet{ips: v4}
	if len(v4) == 0 {
		set.ips, set.args = v6, []string{"-6"}
	}
	for _, ip := range set.ips {
		set.allow = append(set.allow, ip.String())
	}
	set.args = append(set.args, set.allow...)
	return set
}

// baseArgs is nmap's fixed argument set shared by both run paths.
func (t *nmapScanTool) baseArgs(timeout time.Duration) []string {
	secs := int(timeout.Seconds())
	return []string{
		"-sT", "-Pn", "-n", "-oX", "-",
		"--max-retries", "1", "--max-parallelism", "10", "--max-rate", strconv.Itoa(t.rateLimit()),
		"--host-timeout", strconv.Itoa(max(secs-20, 10)) + "s", "--script-timeout", "60s",
	}
}

// runHostNetwork starts nmap in the sandbox on the host network. The
// filesystem is confined & the targets are the vetted addresses; the script
// selection keeps scripts that contact third parties out.
func (t *nmapScanTool) runHostNetwork(ctx context.Context, args []string, dataDir string, timeout time.Duration) (scannerResult, error) {
	state, spec, cleanup, err := t.h.stateDir("sift-nmap-")
	if err != nil {
		return scannerResult{}, err
	}
	defer cleanup()
	spec.Network, spec.Egress = true, nil

	full := t.baseArgs(timeout)
	env := []string{"HOME=" + state, "XDG_CONFIG_HOME=" + state, "XDG_DATA_HOME=" + state}
	if dataDir != "" {
		full = append(full, "--datadir", dataDir)
		env = append(env, "NMAPDIR="+dataDir)
	}
	full = append(full, args...)
	res, err := t.h.runUnder(ctx, spec, "nmap", full, env, timeout)
	if err != nil {
		return res, err
	}
	if res.exitCode != 0 {
		return res, fmt.Errorf("nmap exited %d: %s", res.exitCode, tailLines(res.stderr, 8))
	}
	return res, nil
}

// runConfined starts a SOCKS4 relay admitting only allow, & runs nmap's
// connect scan through it, namespace otherwise shut: kernel-level
// confinement for the port scan itself. Execute already refused
// service/version & scripts up front, so this never carries them.
func (t *nmapScanTool) runConfined(ctx context.Context, args []string, dataDir string, timeout time.Duration, allow []string) (scannerResult, []string, error) {
	state, spec, cleanup, err := t.h.stateDir("sift-nmap-")
	if err != nil {
		return scannerResult{}, nil, err
	}
	defer cleanup()

	p, err := egress.StartSocks4(egress.Policy{Allow: allow})
	if err != nil {
		return scannerResult{}, nil, fmt.Errorf("%w: scope proxy: %w", ErrNmapUnconfined, err)
	}
	defer p.Close()
	if sandbox.EgressNeedsSocket() {
		sockErr := ErrNmapUnconfined
		if t.ep.ListenSocksSocket != nil {
			sockErr = t.ep.ListenSocksSocket(p)
		}
		if sockErr != nil {
			return scannerResult{}, nil, fmt.Errorf("%w: scope proxy socket: %w", ErrNmapUnconfined, sockErr)
		}
	}
	spec.Network, spec.Egress = true, p

	full := t.baseArgs(timeout)
	full = append(full, "--proxies", "socks4://"+p.Addr())
	env := []string{"HOME=" + state, "XDG_CONFIG_HOME=" + state, "XDG_DATA_HOME=" + state}
	if dataDir != "" {
		full = append(full, "--datadir", dataDir)
		env = append(env, "NMAPDIR="+dataDir)
	}
	full = append(full, args...)
	res, err := t.h.runUnder(ctx, spec, "nmap", full, env, timeout)
	refused := p.Refusals("")
	if err != nil {
		return res, refused, err
	}
	if res.exitCode != 0 {
		return res, refused, fmt.Errorf("nmap exited %d: %s", res.exitCode, tailLines(res.stderr, 8))
	}
	return res, refused, nil
}

// save writes the scan's XML under .sift/scans in the workspace & returns its
// workspace-relative path, or "" when there was nothing to keep.
func (t *nmapScanTool) save(ctx context.Context, out []byte, subject string) string {
	if len(out) == 0 {
		return ""
	}
	rel := filepath.Join(".sift", "scans", "nmap-"+t.now().UTC().Format("20060102T150405Z")+".xml")
	abs := filepath.Join(t.h.root, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return ""
	}
	if err := os.WriteFile(abs, out, 0o600); err != nil {
		return ""
	}
	t.h.ledger().artifactFor(ctx, "nmap_scan", subject, rel, out)
	return filepath.ToSlash(rel)
}

func nonEmpty(items ...string) []string {
	return slices.DeleteFunc(items, func(s string) bool { return s == "" })
}

func ifTrue(ok bool, s string) string {
	if ok {
		return s
	}
	return ""
}
