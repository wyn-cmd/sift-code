package sift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

var (
	// ErrNetProbeApprovalRequired: the target is outside scope & no person is attached to approve it.
	ErrNetProbeApprovalRequired = errors.New("target is outside the scan scope and no approver is attached")
	// ErrNetProbeDenied: the user declined probing the target.
	ErrNetProbeDenied = errors.New("the user declined probing this target")
	// ErrNetProbeNoResolver: no DNS resolver is configured on this host.
	ErrNetProbeNoResolver = errors.New("no DNS resolver is configured on this host")
	// ErrNetProbeHostNetworkRequired: ICMP, traceroute & mtr need the host-network
	// opt-in because ICMP cannot be confiningly proxied.
	ErrNetProbeHostNetworkRequired = errors.New("net_probe needs the host network for icmp, traceroute or mtr: run sift-code netprobe network on")
)

const (
	netProbeRate       = 10
	netProbeRateMax    = 100
	netProbeStep       = 5 * time.Second
	netProbeTotalMax   = 300
	netProbeTotalDef   = 90
	netProbeMaxPortNum = 65535
)

var netProbeDomain = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$`)

// NetProbeEndpoint is what net_probe reads from the user's own settings. Scope is
// read on every call so a target added with "always allow" counts at once.
type NetProbeEndpoint struct {
	Scope     func() []string
	RateLimit int
	// Resolver is the DNS server dns checks ask; empty means the host's own.
	Resolver func() string
	// HostNetwork is the opt-in ICMP, traceroute & mtr need; they cannot go
	// through the egress proxy, so the OS stops confining their network.
	HostNetwork func() bool
}

type netProbeTool struct {
	h       scannerHost
	ep      NetProbeEndpoint
	now     func() time.Time
	resolve func(context.Context, string) ([]net.IP, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	sysDNS  func() (string, error)
	runBin  func(ctx context.Context, network bool, bin string, args []string, timeout time.Duration) (scannerResult, error)
	httpGet func(ctx context.Context, rawURL string) ([]byte, error)
}

func newNetProbeTool(h scannerHost, ep NetProbeEndpoint) *netProbeTool {
	d := &net.Dialer{Timeout: netProbeStep}
	return &netProbeTool{h: h, ep: ep, now: time.Now, resolve: resolveScanTarget, dial: d.DialContext, sysDNS: systemResolverAddr}
}

func (t *netProbeTool) Name() string { return "net_probe" }
func (t *netProbeTool) Description() string {
	return "Check one live host's network posture with a few bounded probes. check=tls handshakes with the server to list the TLS versions and cipher suites it accepts, flags legacy versions, insecure or non-forward-secret suites, and judges the certificate chain. check=dns asks the host's resolver about a domain: NS, MX, SOA, CAA, SPF, DMARC, and DNSSEC records with signature expiry. check=dnssec runs delv to validate the DNSSEC chain for a domain. check=axfr asks a domain's name servers for a zone transfer, only with a fresh user approval. check=tcp_ping measures TCP connect time to a port. check=icmp, traceroute and mtr run the installed ping/traceroute/mtr binaries against one host and need the user's host-network opt-in (sift-code netprobe network on). check=rpki validates a prefix against an origin AS, and check=bgp looks up who announces a prefix; both query RIPE Stat, so they write the queried prefix to a third party and require a fresh user acknowledgement. Sends real traffic: a target outside the user's scan scope is put to the user, who may allow it once, for the session, or always. It dials only the addresses the target resolved to when approved. It is not a port scanner & never sends application data."
}
func (t *netProbeTool) ReadOnly() bool { return false }
func (t *netProbeTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["check", "target"],
  "properties": {
    "check": { "type": "string", "enum": ["tls", "dns", "dnssec", "axfr", "tcp_ping", "icmp", "traceroute", "mtr", "rpki", "bgp"], "description": "tls: handshake audit. dns: records & DNSSEC for a domain. dnssec: DNSSEC chain validation with delv. axfr: zone transfer attempt (fresh approval). tcp_ping: TCP connect latency. icmp: ping binary. traceroute: traceroute binary. mtr: mtr report. rpki: prefix/AS origin validation (third-party). bgp: prefix origin lookup (third-party)." },
    "target": { "type": "string", "description": "One host name or address (a domain for dns/dnssec/axfr, a prefix or address for rpki/bgp). No URLs, ports, lists or ranges." },
    "asn": { "type": "string", "description": "Origin AS number for rpki (e.g. AS13335 or 13335)." },
    "port": { "type": "integer", "description": "TCP port for tls and tcp_ping (default 443)." },
    "count": { "type": "integer", "description": "tcp_ping, icmp, mtr and axfr attempt count (default 4, max 20)." },
    "timeout_sec": { "type": "integer", "description": "Overall time limit in seconds (default 90, max 300)." }
  }
}`)
}

type netProbeArgs struct {
	Check      string `json:"check"`
	Target     string `json:"target"`
	ASN        string `json:"asn"`
	Port       int    `json:"port"`
	Count      int    `json:"count"`
	TimeoutSec int    `json:"timeout_sec"`
}

func (t *netProbeTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a netProbeArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("net_probe: invalid args: %w", err)
	}
	port, err := t.prepareProbe(&a)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, clampTimeout(a.TimeoutSec, netProbeTotalDef, netProbeTotalMax))
	defer cancel()
	pace := newPacer(t.rate())
	if a.Check == "rpki" || a.Check == "bgp" {
		return t.lookupCheck(ctx, a, pace)
	}
	target, err := parseScanTarget(a.Target)
	if err != nil || target.arg != target.host {
		return "", fmt.Errorf("net_probe: %w: target must be one host name or address, got %q", ErrScanRejected, a.Target)
	}
	if err := validateProbeTarget(a, target); err != nil {
		return "", err
	}
	var ips []net.IP
	if probeResolves(a.Check) {
		if ips, err = t.resolve(ctx, target.host); err != nil {
			return "", fmt.Errorf("net_probe: %w", err)
		}
	}
	release, err := t.authoriseCheck(ctx, a, target.host, ips)
	if err != nil {
		return "", fmt.Errorf("net_probe: %w", err)
	}
	defer release()
	out, err := t.runProbeCheck(ctx, a, target.host, ips, port, pace)
	if err != nil {
		return "", fmt.Errorf("net_probe: %w", err)
	}
	return capRender(out), nil
}

func (t *netProbeTool) prepareProbe(a *netProbeArgs) (int, error) {
	if _, ok := netProbeProfiles[a.Check]; !ok {
		return 0, fmt.Errorf("net_probe: %w: check must be one of tls, dns, dnssec, axfr, tcp_ping, icmp, traceroute, mtr, rpki or bgp, got %q", ErrScanRejected, a.Check)
	}
	if a.Check == "icmp" || a.Check == "traceroute" || a.Check == "mtr" {
		if t.ep.HostNetwork == nil || !t.ep.HostNetwork() {
			return 0, fmt.Errorf("net_probe: %w", ErrNetProbeHostNetworkRequired)
		}
	}
	port := 443
	if a.Port != 0 {
		port = a.Port
	}
	if port < 1 || port > netProbeMaxPortNum {
		return 0, fmt.Errorf("net_probe: %w: port %d is out of range", ErrScanRejected, a.Port)
	}
	return port, nil
}

func validateProbeTarget(a netProbeArgs, target scanTarget) error {
	switch a.Check {
	case "dns", "dnssec", "axfr":
		if net.ParseIP(target.host) != nil || !netProbeDomain.MatchString(target.host) {
			return fmt.Errorf("net_probe: %w: %s needs a domain name, got %q", ErrScanRejected, a.Check, a.Target)
		}
	}
	return nil
}

func probeResolves(check string) bool {
	switch check {
	case "dns", "dnssec", "axfr", "rpki", "bgp":
		return false
	}
	return true
}

func (t *netProbeTool) authoriseCheck(ctx context.Context, a netProbeArgs, host string, ips []net.IP) (func(), error) {
	if a.Check == "axfr" {
		return t.authoriseFresh(ctx, host, ips, netProbeProfiles[a.Check], true, "DNS zone transfer (AXFR) against the domain's name servers")
	}
	return t.authorise(ctx, host, ips, netProbeProfiles[a.Check])
}

func (t *netProbeTool) runProbeCheck(ctx context.Context, a netProbeArgs, host string, ips []net.IP, port int, pace *pacer) (string, error) {
	first := net.IP(nil)
	if len(ips) > 0 {
		first = ips[0]
	}
	switch a.Check {
	case "tls":
		return t.tlsCheck(ctx, host, first, port, pace)
	case "dns":
		return t.dnsCheck(ctx, host, pace)
	case "dnssec":
		return t.dnssecCheck(ctx, host)
	case "axfr":
		return t.axfrCheck(ctx, host, pace)
	case "tcp_ping":
		return t.tcpPing(ctx, host, first, port, clampCount(a.Count, 4, 20), pace)
	case "icmp":
		return t.icmpCheck(ctx, host, first, clampCount(a.Count, 4, 20))
	case "traceroute":
		return t.tracerouteCheck(ctx, host, first)
	case "mtr":
		return t.mtrCheck(ctx, host, first, clampCount(a.Count, 4, 20))
	}
	return "", fmt.Errorf("net_probe: %w: unsupported check %q", ErrScanRejected, a.Check)
}

var netProbeProfiles = map[string]string{
	"tls": "tls-handshakes", "dns": "dns-queries", "tcp_ping": "tcp-connects",
	"dnssec": "dnssec-validation", "axfr": "dns-zone-transfer", "icmp": "icmp-echo",
	"traceroute": "traceroute", "mtr": "mtr-report", "rpki": "rpki-lookup", "bgp": "bgp-prefix-lookup",
}

func (t *netProbeTool) authorise(ctx context.Context, host string, ips []net.IP, profile string) (func(), error) {
	return t.authoriseFresh(ctx, host, ips, profile, false, "")
}

func (t *netProbeTool) authoriseFresh(ctx context.Context, host string, ips []net.IP, profile string, fresh bool, action string) (func(), error) {
	scope := scopeOf(t.ep.Scope)
	return authoriseScan(ctx, scanAuth{scanner: "net_probe", cli: "netprobe", required: ErrNetProbeApprovalRequired, denied: ErrNetProbeDenied, h: t.h, fresh: fresh, action: action},
		scope, t.rate(), host, ips, profile)
}

func (t *netProbeTool) rate() int {
	return clampRate(t.ep.RateLimit, netProbeRate, netProbeRateMax)
}

// pacer spaces probes so a call never exceeds the configured requests per second.
type pacer struct {
	every time.Duration
	last  time.Time
}

func newPacer(perSecond int) *pacer {
	return &pacer{every: time.Second / time.Duration(max(perSecond, 1))}
}

func (p *pacer) wait(ctx context.Context) error {
	if d := time.Until(p.last.Add(p.every)); d > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
	}
	p.last = time.Now()
	return ctx.Err()
}

func joinFindings(b *strings.Builder, findings []string) {
	if len(findings) == 0 {
		b.WriteString("\nFindings: none.\n")
		return
	}
	b.WriteString("\nFindings:\n")
	for _, f := range findings {
		b.WriteString("- " + f + "\n")
	}
}
