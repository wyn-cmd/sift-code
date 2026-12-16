package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	netProbeExtTimeout  = 30 * time.Second
	netProbeHTTPTimeout = 15 * time.Second
	netProbeRPKIBase    = "https://stat.ripe.net/data/"
)

func (t *netProbeTool) execExternal(ctx context.Context, network bool, bin string, args []string, timeout time.Duration) (scannerResult, error) {
	if t.runBin != nil {
		return t.runBin(ctx, network, bin, args, timeout)
	}
	state, spec, cleanup, err := t.h.stateDir("sift-netprobe-")
	if err != nil {
		return scannerResult{}, err
	}
	defer cleanup()
	spec.Network, spec.Egress = network, nil
	env := []string{"HOME=" + state, "XDG_CONFIG_HOME=" + state, "XDG_DATA_HOME=" + state, "XDG_CACHE_HOME=" + state}
	return t.h.runUnder(ctx, spec, bin, args, env, timeout)
}

func remainingTimeout(ctx context.Context, def time.Duration) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		if left := time.Until(deadline); left > 0 {
			return left
		}
		return time.Second
	}
	return def
}

func (t *netProbeTool) probeResolver() (string, error) {
	server, err := NormalizeResolver(func() string {
		if t.ep.Resolver != nil {
			return t.ep.Resolver()
		}
		return ""
	}())
	if err != nil || server != "" {
		return server, err
	}
	return t.sysDNS()
}

func (t *netProbeTool) icmpCheck(ctx context.Context, host string, ip net.IP, count int) (string, error) {
	secs := int(remainingTimeout(ctx, netProbeExtTimeout).Seconds())
	if secs < 1 {
		secs = 1
	}
	res, err := t.execExternal(ctx, true, "ping", []string{"-n", "-c", strconv.Itoa(count), "-w", strconv.Itoa(secs), ip.String()}, remainingTimeout(ctx, netProbeExtTimeout))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "icmp_ping %s (%s): exit %d\n", host, ip, res.exitCode)
	out := strings.TrimSpace(string(res.stdout))
	if out != "" {
		b.WriteString(out + "\n")
	}
	if res.exitCode != 0 && res.stderr != "" {
		b.WriteString("stderr: " + stderrTail(res.stderr) + "\n")
	}
	return b.String(), nil
}

func (t *netProbeTool) tracerouteCheck(ctx context.Context, host string, ip net.IP) (string, error) {
	res, err := t.execExternal(ctx, true, "traceroute", []string{"-n", "-q", "1", "-w", "1", "-m", "20", ip.String()}, remainingTimeout(ctx, netProbeExtTimeout))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "traceroute %s (%s): exit %d\n", host, ip, res.exitCode)
	out := strings.TrimSpace(string(res.stdout))
	if out != "" {
		b.WriteString(out + "\n")
	}
	if res.stderr != "" {
		b.WriteString("stderr: " + stderrTail(res.stderr) + "\n")
	}
	return b.String(), nil
}

func (t *netProbeTool) mtrCheck(ctx context.Context, host string, ip net.IP, count int) (string, error) {
	res, err := t.execExternal(ctx, true, "mtr", []string{"-n", "-r", "-c", strconv.Itoa(count), ip.String()}, remainingTimeout(ctx, netProbeExtTimeout))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "mtr_report %s (%s): exit %d\n", host, ip, res.exitCode)
	out := strings.TrimSpace(string(res.stdout))
	if out != "" {
		b.WriteString(out + "\n")
	}
	if res.stderr != "" {
		b.WriteString("stderr: " + stderrTail(res.stderr) + "\n")
	}
	return b.String(), nil
}

func (t *netProbeTool) dnssecCheck(ctx context.Context, domain string) (string, error) {
	server, err := t.probeResolver()
	if err != nil {
		return "", err
	}
	host, port, splitErr := net.SplitHostPort(server)
	args := []string{"@" + host}
	if splitErr == nil && port != "" && port != "53" {
		args = append(args, "-p", port)
	}
	args = append(args, domain, "A", "+root")
	res, err := t.execExternal(ctx, true, "delv", args, remainingTimeout(ctx, netProbeExtTimeout))
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(res.stdout) + "\n" + res.stderr)
	status := "unknown"
	switch {
	case strings.Contains(text, "fully validated"):
		status = "secure"
	case strings.Contains(text, "validation failed"), strings.Contains(text, "bogus"):
		status = "bogus"
	case strings.Contains(text, "unsigned answer"), strings.Contains(text, "insecure"):
		status = "insecure"
	case res.exitCode != 0:
		status = "lookup failed"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "dnssec_check %s via %s (%s): %s\n", domain, server, "delv", status)
	lines := strings.Split(text, "\n")
	if len(lines) > 12 {
		lines = lines[:12]
	}
	for _, line := range lines {
		if line = strings.TrimSpace(line); line != "" {
			b.WriteString("  " + line + "\n")
		}
	}
	if status == "bogus" {
		b.WriteString("\nFindings:\n- [high] DNSSEC validation failed for this domain/answer\n")
	}
	return b.String(), nil
}

func (t *netProbeTool) axfrCheck(ctx context.Context, domain string, pace *pacer) (string, error) {
	server, err := t.probeResolver()
	if err != nil {
		return "", err
	}
	p := &dnsProbe{t: t, ctx: ctx, server: server, pace: pace}
	nsReply := p.get(domain, dnsmessage.TypeNS)
	var names []string
	for _, r := range ofType(nsReply.answers, dnsmessage.TypeNS) {
		if body, ok := r.Body.(*dnsmessage.NSResource); ok {
			names = append(names, strings.TrimSuffix(body.NS.String(), "."))
		}
	}
	if len(names) == 0 {
		return fmt.Sprintf("axfr %s: no NS records were returned by %s, so no name server was tried\n", domain, server), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "axfr %s (name servers: %s)\n", domain, strings.Join(names, ", "))
	tried := 0
	for _, name := range names {
		if tried >= 3 {
			break
		}
		ips, err := t.resolve(ctx, name)
		if err != nil || len(ips) == 0 {
			fmt.Fprintf(&b, "  %s: could not resolve an address (%v)\n", name, err)
			continue
		}
		tried++
		if err := pace.wait(ctx); err != nil {
			return "", err
		}
		res, err := t.execExternal(ctx, true, "dig", []string{"@" + ips[0].String(), domain, "AXFR", "+time=5", "+tries=1"}, remainingTimeout(ctx, netProbeExtTimeout))
		if err != nil {
			fmt.Fprintf(&b, "  %s (%s): could not run dig: %s\n", name, ips[0], oneLine(err.Error(), 120))
			continue
		}
		out := strings.TrimSpace(string(res.stdout))
		if res.exitCode == 0 && strings.Contains(out, "XFR size:") && !strings.Contains(out, "Transfer failed") {
			fmt.Fprintf(&b, "  %s (%s): zone transfer accepted\n", name, ips[0])
			b.WriteString(out + "\n")
			return b.String(), nil
		}
		reason := axfrFailureReason(res)
		fmt.Fprintf(&b, "  %s (%s): transfer refused or unsupported: %s\n", name, ips[0], reason)
	}
	if tried == 0 {
		b.WriteString("  no name server address could be resolved; nothing was sent.\n")
	} else {
		b.WriteString("  the servers that answered do not support an open AXFR for this zone.\n")
	}
	return b.String(), nil
}

func axfrFailureReason(res scannerResult) string {
	text := strings.TrimSpace(res.stderr)
	if text == "" {
		text = strings.TrimSpace(string(res.stdout))
	}
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, ";") {
			return oneLine(line, 140)
		}
	}
	if text != "" {
		return oneLine(text, 140)
	}
	return fmt.Sprintf("dig exited %d", res.exitCode)
}

func (t *netProbeTool) lookupCheck(ctx context.Context, a netProbeArgs, pace *pacer) (string, error) {
	prefix, ip, err := parseProbePrefix(a.Target)
	if err != nil {
		return "", fmt.Errorf("net_probe: %w", err)
	}
	asn := ""
	if a.Check == "rpki" {
		asn, err = normalizeASN(a.ASN)
		if err != nil {
			return "", fmt.Errorf("net_probe: %w", err)
		}
	}
	profile := netProbeProfiles[a.Check]
	if asn != "" {
		profile += " " + asn
	}
	release, err := t.authoriseFresh(ctx, prefix, []net.IP{ip}, profile, true,
		"third-party lookup: sends the queried prefix to RIPE Stat for "+a.Check+" over HTTP")
	if err != nil {
		return "", fmt.Errorf("net_probe: %w", err)
	}
	defer release()
	if err := pace.wait(ctx); err != nil {
		return "", err
	}
	if a.Check == "rpki" {
		return t.rpkiCheck(ctx, prefix, asn)
	}
	return t.bgpCheck(ctx, prefix)
}

func parseProbePrefix(raw string) (string, net.IP, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\n") {
		return "", nil, fmt.Errorf("%w: target must be one IP or CIDR prefix, got %q", ErrScanRejected, raw)
	}
	if strings.Contains(raw, "/") {
		ip, n, err := net.ParseCIDR(raw)
		if err != nil {
			return "", nil, fmt.Errorf("%w: %q is not a CIDR prefix", ErrScanRejected, raw)
		}
		if ones, _ := n.Mask.Size(); ones == 0 {
			return "", nil, fmt.Errorf("%w: %q covers every address", ErrScanRejected, raw)
		}
		if ip.IsMulticast() || ip.IsUnspecified() {
			return "", nil, fmt.Errorf("%w: %q is not a routable prefix", ErrScanRejected, raw)
		}
		return n.String(), ip, nil
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return "", nil, fmt.Errorf("%w: target must be one IP or CIDR prefix, got %q", ErrScanRejected, raw)
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return "", nil, fmt.Errorf("%w: %q is not a routable address", ErrScanRejected, raw)
	}
	bits := 128
	if ip.To4() != nil {
		ip = ip.To4()
		bits = 32
	}
	n := &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	return n.String(), ip, nil
}

func normalizeASN(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: rpki requires asn (for example AS13335)", ErrScanRejected)
	}
	trimmed := strings.TrimPrefix(strings.TrimPrefix(raw, "AS"), "as")
	n, err := strconv.ParseUint(trimmed, 10, 32)
	if err != nil || n == 0 {
		return "", fmt.Errorf("%w: asn %q must be an AS number such as AS13335", ErrScanRejected, raw)
	}
	return "AS" + strconv.FormatUint(n, 10), nil
}

func (t *netProbeTool) fetchJSON(ctx context.Context, rawURL string) ([]byte, error) {
	if t.httpGet != nil {
		return t.httpGet(ctx, rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sift-code-net-probe")
	client := &http.Client{Timeout: netProbeHTTPTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, req.URL.Host)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

type ripeEnvelope struct {
	Status string          `json:"status"`
	Data   json.RawMessage `json:"data"`
}

func decodeRIPE(body []byte, out any) error {
	var env ripeEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("unreadable RIPE Stat answer: %w", err)
	}
	if env.Status != "ok" {
		return fmt.Errorf("RIPE Stat answered status %q", env.Status)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("unreadable RIPE Stat data: %w", err)
	}
	return nil
}

func (t *netProbeTool) rpkiCheck(ctx context.Context, prefix, asn string) (string, error) {
	q := url.Values{"resource": {asn}, "prefix": {prefix}}
	body, err := t.fetchJSON(ctx, netProbeRPKIBase+"rpki-validation/data.json?"+q.Encode())
	if err != nil {
		return "", err
	}
	var data struct {
		Status         string `json:"status"`
		Validator      string `json:"validator"`
		ValidatingROAs []struct {
			Origin    string `json:"origin"`
			Prefix    string `json:"prefix"`
			Validity  string `json:"validity"`
			MaxLength int    `json:"max_length"`
		} `json:"validating_roas"`
	}
	if err := decodeRIPE(body, &data); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "rpki_check %s origin %s (RIPE Stat, validator %s): %s\n", prefix, asn, orNone(data.Validator), orNone(data.Status))
	if len(data.ValidatingROAs) == 0 {
		b.WriteString("  no validating ROAs covered this prefix/origin\n")
	} else {
		b.WriteString("  validating ROAs:\n")
		for _, roa := range data.ValidatingROAs {
			fmt.Fprintf(&b, "    origin AS%s prefix %s max_length %d (%s)\n", roa.Origin, roa.Prefix, roa.MaxLength, roa.Validity)
		}
	}
	switch data.Status {
	case "invalid":
		b.WriteString("\nFindings:\n- [high] RPKI validation is invalid for this origin/prefix\n")
	case "unknown":
		b.WriteString("\nFindings:\n- [medium] RPKI validation status is unknown (no covering ROA)\n")
	}
	b.WriteString("\nNote: this query was sent to stat.ripe.net.\n")
	return b.String(), nil
}

func (t *netProbeTool) bgpCheck(ctx context.Context, prefix string) (string, error) {
	q := url.Values{"resource": {prefix}}
	body, err := t.fetchJSON(ctx, netProbeRPKIBase+"prefix-overview/data.json?"+q.Encode())
	if err != nil {
		return "", err
	}
	var data struct {
		Resource        string `json:"resource"`
		Announced       bool   `json:"announced"`
		IsLessSpecific  bool   `json:"is_less_specific"`
		RelatedPrefixes []any  `json:"related_prefixes"`
		ASNs            []struct {
			ASN    int    `json:"asn"`
			Holder string `json:"holder"`
		} `json:"asns"`
	}
	if err := decodeRIPE(body, &data); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "bgp_check %s (RIPE Stat): announced=%v, related prefixes=%d\n", orNone(data.Resource), data.Announced, len(data.RelatedPrefixes))
	if len(data.ASNs) == 0 {
		b.WriteString("  no origin ASN was returned\n")
	} else {
		b.WriteString("  origin ASNs:\n")
		for _, asn := range data.ASNs {
			fmt.Fprintf(&b, "    AS%d %s\n", asn.ASN, oneLine(asn.Holder, 120))
		}
	}
	if !data.Announced {
		b.WriteString("\nFindings:\n- [medium] the prefix is not announced in the RIS routing data\n")
	}
	b.WriteString("\nNote: this query was sent to stat.ripe.net.\n")
	return b.String(), nil
}
