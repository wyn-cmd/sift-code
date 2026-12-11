package doctor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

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
	return SiftReport{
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
