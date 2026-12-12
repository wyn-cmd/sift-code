package doctor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"reasonix/internal/base/secrets"
	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

// SiftReport captures sift-code's cybersecurity & network engineering posture:
// egress redaction policy, wyn-cmd triage CLIs, system net/sec CLIs, and SSH hosts.
type SiftReport struct {
	EgressRedaction  string                    `json:"egress_redaction"`
	RedactPrivateIPs bool                      `json:"redact_private_ips"`
	RedactEmails     bool                      `json:"redact_emails"`
	WynCmdTools      []sift.ExternalToolStatus `json:"wyn_cmd_tools"`
	SystemTools      []sift.ExternalToolStatus `json:"system_tools"`
	SSHConfigExists  bool                      `json:"ssh_config_exists"`
	SuzieQ           SuzieQStatus              `json:"suzieq"`
	ReadOnlyMCP      []string                  `json:"read_only_mcp"`
	Batfish          BatfishSettings           `json:"batfish"`
}

// BatfishSettings is the [sift.batfish] container batfish_query would start, where "auto" runtime means podman or else docker.
type BatfishSettings struct {
	Address string `json:"address"`
	Runtime string `json:"runtime"`
	Memory  string `json:"memory"`
}

// SuzieQStatus reports whether suzieq_query can reach a server, including the redacted endpoint and whether the key variable is set.
type SuzieQStatus struct {
	URL       string `json:"url,omitempty"`
	KeyEnv    string `json:"key_env"`
	KeySet    bool   `json:"key_set"`
	VerifyTLS bool   `json:"verify_tls"`
}

var systemNetSecTools = []string{
	"tshark", "tcpdump", "mtr", "dig", "ss", "nft", "iptables", "wg",
	"semgrep", "trivy", "yara", "osqueryi", "nuclei", "nmap",
}

// CollectSift probes the local environment for sift-code triage & network tools.
func CollectSift(cfg *config.Config) SiftReport {
	if cfg == nil {
		cfg = config.Default()
	}
	sys := make([]sift.ExternalToolStatus, 0, len(systemNetSecTools))
	for _, name := range systemNetSecTools {
		p, err := exec.LookPath(name)
		sys = append(sys, sift.ExternalToolStatus{
			Name:      name,
			Installed: err == nil && p != "",
			Path:      p,
		})
	}
	sshExists := false
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if _, err := os.Stat(filepath.Join(home, ".ssh", "config")); err == nil {
			sshExists = true
		}
	}
	sq := cfg.Sift.SuzieQ
	key := config.ResolveCredentialForRoot(".", sq.KeyEnv())
	readOnly := []string{}
	for _, p := range cfg.Plugins {
		if p.ReadOnly {
			readOnly = append(readOnly, p.Name)
		}
	}
	return SiftReport{
		SuzieQ:           SuzieQStatus{URL: secrets.RedactEndpoint(sq.URL), KeyEnv: sq.KeyEnv(), KeySet: key.Set && key.Value != "", VerifyTLS: sq.TLSVerified()},
		ReadOnlyMCP:      readOnly,
		Batfish:          batfishSettings(cfg.Sift.Batfish),
		EgressRedaction:  cfg.Secrets.NormalizedEgressRedaction(),
		RedactPrivateIPs: cfg.Secrets.RedactPrivateIPs,
		RedactEmails:     cfg.Secrets.RedactEmails,
		WynCmdTools:      sift.DetectInstalledTools(),
		SystemTools:      sys,
		SSHConfigExists:  sshExists,
	}
}

// RenderSiftText renders SiftReport in concise, terminal-friendly text.
func RenderSiftText(r SiftReport) string {
	var b strings.Builder
	b.WriteString("sift-code security & network diagnostics\n")
	fmt.Fprintf(&b, "  egress_redaction:   %s (private_ips=%v, emails=%v)\n", r.EgressRedaction, r.RedactPrivateIPs, r.RedactEmails)
	fmt.Fprintf(&b, "  ssh_config (~/.ssh/config): present=%v\n", r.SSHConfigExists)
	if r.SuzieQ.URL == "" {
		b.WriteString("  suzieq:             not configured ([sift.suzieq] url)\n")
	} else {
		fmt.Fprintf(&b, "  suzieq:             %s (key %s set=%v, verify_tls=%v)\n", r.SuzieQ.URL, r.SuzieQ.KeyEnv, r.SuzieQ.KeySet, r.SuzieQ.VerifyTLS)
	}
	fmt.Fprintf(&b, "  batfish:            %s, runtime %s, memory %s (live state: sift-code batfish status)\n", r.Batfish.Address, r.Batfish.Runtime, r.Batfish.Memory)
	if len(r.ReadOnlyMCP) == 0 {
		b.WriteString("  read_only MCP:      none (add one with: sift-code mcp add --preset netbox)\n")
	} else {
		fmt.Fprintf(&b, "  read_only MCP:      %s\n", strings.Join(r.ReadOnlyMCP, ", "))
	}

	writeGroup := func(title string, tools []sift.ExternalToolStatus) {
		var installed, missing []string
		for _, t := range tools {
			if t.Installed {
				installed = append(installed, t.Name)
			} else {
				missing = append(missing, t.Name)
			}
		}
		fmt.Fprintf(&b, "\n%s (%d/%d installed):\n", title, len(installed), len(tools))
		if len(installed) > 0 {
			fmt.Fprintf(&b, "  installed: %s\n", strings.Join(installed, ", "))
		}
		if len(missing) > 0 {
			fmt.Fprintf(&b, "  missing:   %s\n", strings.Join(missing, ", "))
		}
	}

	writeGroup("wyn-cmd triage CLIs", r.WynCmdTools)
	writeGroup("system security & network CLIs", r.SystemTools)
	return b.String()
}

func batfishSettings(bf config.BatfishConfig) BatfishSettings {
	runtime := bf.Runtime
	if runtime == "" {
		runtime = "auto"
	}
	return BatfishSettings{Address: fmt.Sprintf("127.0.0.1:%d", bf.PortOr()), Runtime: runtime, Memory: bf.MemoryOr()}
}
