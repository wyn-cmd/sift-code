package sift

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type netConfigLintTool struct {
	root string
}

func newNetConfigLintTool(root string) *netConfigLintTool { return &netConfigLintTool{root: root} }

func (t *netConfigLintTool) Name() string { return "net_config_lint" }
func (t *netConfigLintTool) Description() string {
	return "Lint network configuration files across Linux (nftables, iptables, WireGuard), Enterprise routers/switches (Cisco IOS/NX-OS, Junos, Arista), and Cloud/Container networking (Kubernetes NetworkPolicy, Terraform/VPC Security Groups, nginx, HAProxy) for security, blast-radius, and misconfiguration issues."
}
func (t *netConfigLintTool) ReadOnly() bool { return true }
func (t *netConfigLintTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Relative path to the network configuration file within the workspace." },
    "kind": { "type": "string", "enum": ["auto", "linux", "enterprise", "cloud", "proxy"], "description": "Optional domain hint (default: auto)." }
  }
}`)
}

var (
	// Enterprise router/switch patterns
	entPlainPwdPat    = regexp.MustCompile(`(?i)^\s*(?:enable\s+password|username\s+\S+.*\bpassword\s+[07]\b|password\s+[07]\s+\S+)`)
	entSNMPDefaultPat = regexp.MustCompile(`(?i)^\s*snmp-server\s+community\s+(?:public|private)\b`)
	entHTTPServerPat  = regexp.MustCompile(`(?i)^\s*ip\s+http\s+server\b`)
	entTelnetPat      = regexp.MustCompile(`(?i)^\s*transport\s+input\b.*\btelnet\b`)
	entPermitAnyPat   = regexp.MustCompile(`(?i)\bpermit\s+(?:ip|tcp|udp)\s+any\s+any(?:\s+eq\s+(?:22|23|3389|ssh|telnet))?\s*$`)

	// Linux firewall / WireGuard patterns
	nftPolicyAcceptPat = regexp.MustCompile(`(?i)\bhook\s+(?:input|forward)\b.*\bpolicy\s+accept\b`)
	wgPrivKeyPat       = regexp.MustCompile(`(?i)^\s*PrivateKey\s*=\s*[A-Za-z0-9+/=]{32,}`)
	wgAllowAllPat      = regexp.MustCompile(`(?i)^\s*AllowedIPs\s*=\s*0\.0\.0\.0/0\b`)
	iptablesOpenSSHPat = regexp.MustCompile(`(?i)-A\s+INPUT\b.*--dport\s+(?:22|23|3389)\b.*-j\s+ACCEPT\b`)

	// Cloud / K8s / Proxy patterns
	cloudCIDRAllPat    = regexp.MustCompile(`(?:0\.0\.0\.0/0|::/0)`)
	cloudSensPortPat   = regexp.MustCompile(`(?i)(?:from_port|to_port|port)\s*[:=]\s*(?:22|23|3389|5432|3306|6379|27017)\b`)
	k8sAllowAllIngPat  = regexp.MustCompile(`^\s*ingress:\s*\[\s*\{\s*\}\s*\]`)
	proxyWeakTLSPat    = regexp.MustCompile(`(?i)\b(?:ssl_protocols|ssl-min-ver)\b.*\b(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?)\b`)
	proxyNoVerifyPat   = regexp.MustCompile(`(?i)\bproxy_ssl_verify\s+off\b`)
	proxyServerTokPat  = regexp.MustCompile(`(?i)\bserver_tokens\s+on\b`)
)

func (t *netConfigLintTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path string `json:"path"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("net_config_lint: invalid args: %w", err)
	}
	target, ok := resolveConfinedPath(t.root, args.Path)
	if !ok {
		return "", fmt.Errorf("net_config_lint: path %q escapes workspace root", args.Path)
	}
	f, err := os.Open(target)
	if err != nil {
		return "", fmt.Errorf("net_config_lint: %w", err)
	}
	defer f.Close()

	rel, _ := filepath.Rel(t.root, target)
	var findings []auditFinding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)

	lineNo := 0
	var hasSensitivePortLine int
	var hasOpenCIDRLine int

	for sc.Scan() {
		lineNo++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
			continue
		}

		// Enterprise checks
		if entPlainPwdPat.MatchString(line) {
			findings = append(findings, auditFinding{"HIGH", rel, lineNo, "enterprise_weak_password", "uses plaintext or weak Cisco Type-7 password; use secret / scrypt / Type 8/9"})
		}
		if entSNMPDefaultPat.MatchString(line) {
			findings = append(findings, auditFinding{"HIGH", rel, lineNo, "enterprise_default_snmp", "default SNMP community string (public/private); migrate to SNMPv3 authPriv"})
		}
		if entHTTPServerPat.MatchString(line) {
			findings = append(findings, auditFinding{"MEDIUM", rel, lineNo, "enterprise_plaintext_http_mgmt", "plaintext HTTP management server enabled; use ip http secure-server"})
		}
		if entTelnetPat.MatchString(line) {
			findings = append(findings, auditFinding{"HIGH", rel, lineNo, "enterprise_telnet_enabled", "Telnet enabled on VTY line; restrict to transport input ssh"})
		}
		if entPermitAnyPat.MatchString(line) {
			findings = append(findings, auditFinding{"MEDIUM", rel, lineNo, "enterprise_permit_any_any", "broad permit any any ACL rule; verify least-privilege scope and rule ordering"})
		}

		// Linux / WireGuard checks
		if nftPolicyAcceptPat.MatchString(line) {
			findings = append(findings, auditFinding{"MEDIUM", rel, lineNo, "nftables_default_accept", "input/forward chain defaults to policy accept; prefer policy drop with explicit allows"})
		}
		if iptablesOpenSSHPat.MatchString(line) && !strings.Contains(line, "-s ") {
			findings = append(findings, auditFinding{"MEDIUM", rel, lineNo, "iptables_unrestricted_mgmt_port", "INPUT rule accepts management port without source restriction (-s)"})
		}
		if wgPrivKeyPat.MatchString(line) {
			findings = append(findings, auditFinding{"HIGH", rel, lineNo, "wireguard_plaintext_private_key", "plaintext WireGuard PrivateKey present in config file; protect permissions (0600) or load via PostUp"})
		}
		if wgAllowAllPat.MatchString(line) {
			findings = append(findings, auditFinding{"INFO", rel, lineNo, "wireguard_full_tunnel", "AllowedIPs includes 0.0.0.0/0 (full tunnel); verify remote SSH lockout prevention"})
		}

		// Cloud / K8s / Proxy checks
		if k8sAllowAllIngPat.MatchString(line) {
			findings = append(findings, auditFinding{"HIGH", rel, lineNo, "k8s_netpol_allow_all_ingress", "Kubernetes NetworkPolicy ingress: [{}] allows traffic from all pods and external IPs"})
		}
		if cloudSensPortPat.MatchString(line) {
			hasSensitivePortLine = lineNo
		}
		if cloudCIDRAllPat.MatchString(line) {
			hasOpenCIDRLine = lineNo
		}
		if hasSensitivePortLine > 0 && hasOpenCIDRLine > 0 && absInt(hasSensitivePortLine-hasOpenCIDRLine) <= 8 {
			findings = append(findings, auditFinding{"HIGH", rel, hasOpenCIDRLine, "cloud_sg_open_sensitive_port", fmt.Sprintf("world-open CIDR (0.0.0.0/0 or ::/0) near sensitive port at L%d", hasSensitivePortLine)})
			hasSensitivePortLine, hasOpenCIDRLine = 0, 0
		}
		if proxyWeakTLSPat.MatchString(line) {
			findings = append(findings, auditFinding{"HIGH", rel, lineNo, "proxy_weak_tls", "legacy SSL/TLS protocol (< TLSv1.2) enabled; restrict to TLSv1.2 and TLSv1.3"})
		}
		if proxyNoVerifyPat.MatchString(line) {
			findings = append(findings, auditFinding{"MEDIUM", rel, lineNo, "proxy_ssl_verify_off", "upstream TLS certificate verification disabled (proxy_ssl_verify off)"})
		}
		if proxyServerTokPat.MatchString(line) {
			findings = append(findings, auditFinding{"LOW", rel, lineNo, "proxy_server_tokens_on", "server_tokens on exposes exact proxy version in response headers"})
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "net_config_lint: %s (%d lines scanned, %d finding(s))\n", rel, lineNo, len(findings))
	for _, fd := range findings {
		fmt.Fprintf(&b, "- [%s] %s:%d (%s) %s\n", fd.Severity, fd.File, fd.Line, fd.Rule, fd.Detail)
	}
	return b.String(), nil
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
