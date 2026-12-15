package doctor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"reasonix/internal/base/secrets"
	"reasonix/internal/contract/config"
	"reasonix/internal/safety/sandbox"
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
	Nuclei           NucleiSettings            `json:"nuclei"`
	Nmap             NmapSettings              `json:"nmap"`
	Engagement       EngagementStatus          `json:"engagement"`
	Nornir           NornirSettings            `json:"nornir"`
	Intel            sift.IntelStatus          `json:"intel"`
	Volatility       VolatilitySettings        `json:"volatility"`
}

// VolatilitySettings is the [sift.volatility] container configuration volatility_inspect uses.
type VolatilitySettings struct {
	Runtime      string `json:"runtime"`
	Image        string `json:"image"`
	Memory       string `json:"memory"`
	CPUs         string `json:"cpus"`
	SymbolsDir   string `json:"symbols_dir,omitempty"`
	SymbolsFound bool   `json:"symbols_found,omitempty"`
}

// NornirSettings is what bounds the Nornir device tools.
type NornirSettings struct {
	Python      string   `json:"python,omitempty"`
	PythonFound bool     `json:"python_found"`
	Scope       []string `json:"scope"`
	CredsSet    bool     `json:"credentials_set"`
}

// NucleiSettings is what bounds nuclei_scan: the user's scope, its rate limit,
// the templates it would run, and whether this host can confine a scan.
type NucleiSettings struct {
	Scope        []string `json:"scope"`
	RateLimit    int      `json:"rate_limit"`
	TemplatesDir string   `json:"templates_dir,omitempty"`
	TemplatesAge string   `json:"templates_age,omitempty"`
	Confinable   bool     `json:"confinable"`
}

// EngagementStatus is the authorised test active scans are checked against.
// WindowNote says why a set window is closed.
type EngagementStatus struct {
	Name        string `json:"name,omitempty"`
	Client      string `json:"client,omitempty"`
	Reference   string `json:"reference,omitempty"`
	WindowStart string `json:"window_start,omitempty"`
	WindowEnd   string `json:"window_end,omitempty"`
	WindowOpen  bool   `json:"window_open"`
	WindowNote  string `json:"window_note,omitempty"`
	Authorised  bool   `json:"authorised"`
	Authority   string `json:"authority,omitempty"`
	SharedScope int    `json:"shared_scope"`
}

// NmapSettings is what bounds nmap_scan: the user's scope, its rate limit,
// the script database it would use, and whether this host can confine a scan.
type NmapSettings struct {
	Scope      []string `json:"scope"`
	RateLimit  int      `json:"rate_limit"`
	ScriptDir  string   `json:"script_dir,omitempty"`
	Confinable bool     `json:"confinable"`
	// HostNetwork is whether the user has allowed nmap_scan to use the host network.
	HostNetwork bool `json:"host_network"`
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
	"semgrep", "trivy", "yara", "yr", "osqueryi", "gitleaks", "kube-bench", "nuclei", "nmap",
	"objdump", "readelf", "nm", "binwalk", "exiftool", "steghide", "foremost", "radare2", "gdb", "john",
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
		Nuclei:           nucleiSettings(cfg.Sift.Nuclei),
		Nmap:             nmapSettings(cfg.Sift.Nmap),
		Engagement:       engagementStatus(cfg.Sift.Engagement, time.Now()),
		Nornir:           nornirSettings(cfg.Sift.Nornir),
		Intel:            sift.ProbeIntel(cfg.Sift.Intel.Dir),
		Volatility:       volatilitySettings(cfg.Sift.Volatility),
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
	scope := "empty, every target is asked about (sift-code nuclei scope add ...)"
	if len(r.Nuclei.Scope) > 0 {
		scope = strings.Join(r.Nuclei.Scope, ", ")
	}
	templates := "not installed (sift-code nuclei update-templates)"
	if r.Nuclei.TemplatesDir != "" {
		templates = r.Nuclei.TemplatesDir + ", last changed " + r.Nuclei.TemplatesAge
	}
	fmt.Fprintf(&b, "  nuclei scope:       %s; %d requests/s; confinement available=%v\n", scope, r.Nuclei.RateLimit, r.Nuclei.Confinable)
	fmt.Fprintf(&b, "  nuclei templates:   %s\n", templates)
	nmapScope := "empty, every target is asked about (sift-code nmap scope add ...)"
	if len(r.Nmap.Scope) > 0 {
		nmapScope = strings.Join(r.Nmap.Scope, ", ")
	}
	fmt.Fprintf(&b, "  engagement:         %s\n", engagementLine(r.Engagement))
	fmt.Fprintf(&b, "  nmap scope:         %s; %d connections/s; scripts %s; filesystem confinement=%v; host network allowed=%v\n", nmapScope, r.Nmap.RateLimit, orNone(r.Nmap.ScriptDir), r.Nmap.Confinable, r.Nmap.HostNetwork)
	if r.Nornir.Python == "" {
		b.WriteString("  nornir:             not set up (sift-code nornir setup)\n")
	} else {
		fmt.Fprintf(&b, "  nornir:             %s (found=%v), device scope %v, credentials set=%v\n", r.Nornir.Python, r.Nornir.PythonFound, r.Nornir.Scope, r.Nornir.CredsSet)
	}
	if r.Intel.Cached() {
		fmt.Fprintf(&b, "  exploit intel:      KEV %s, EPSS %s (refresh: sift-code intel update)\n", orNone(r.Intel.KEVVersion), orNone(r.Intel.EPSSDate))
	} else {
		b.WriteString("  exploit intel:      not cached (sift-code intel update)\n")
	}
	fmt.Fprintf(&b, "  volatility:         %s, runtime %s, limits %s RAM / %s CPUs (live state: sift-code volatility status)\n", r.Volatility.Image, r.Volatility.Runtime, r.Volatility.Memory, r.Volatility.CPUs)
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

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func nornirSettings(n config.NornirConfig) NornirSettings {
	_, err := os.Stat(n.Python)
	user, pass, _ := n.CredentialEnvs()
	u, p := config.ResolveCredentialForRoot(".", user), config.ResolveCredentialForRoot(".", pass)
	scope := n.Scope
	if scope == nil {
		scope = []string{}
	}
	return NornirSettings{Python: n.Python, PythonFound: n.Python != "" && err == nil, Scope: scope, CredsSet: u.Set && p.Set}
}

func nucleiSettings(n config.NucleiConfig) NucleiSettings {
	st := sift.ProbeNucleiTemplates(sift.ResolveNucleiTemplatesDir(os.Getenv))
	scope := n.Scope
	if scope == nil {
		scope = []string{}
	}
	return NucleiSettings{Scope: scope, RateLimit: n.RateLimitOr(), TemplatesDir: st.TemplatesDir, TemplatesAge: st.TemplatesAge,
		Confinable: sandbox.Available() && sandbox.EgressSupported()}
}

func engagementStatus(e config.EngagementConfig, now time.Time) EngagementStatus {
	st := EngagementStatus{Name: e.Name, Client: e.Client, Reference: e.Reference, WindowStart: e.WindowStart, WindowEnd: e.WindowEnd, WindowOpen: true}
	s := sift.EngagementSettings{Reference: e.Reference, AuthorisedBy: e.AuthorisedBy, SelfOwned: e.SelfOwned, WindowStart: e.WindowStart, WindowEnd: e.WindowEnd}
	st.SharedScope = len(e.Scope)
	if s.CheckAuthorised() == nil {
		st.Authorised, st.Authority = true, s.Authority()
	}
	if err := s.CheckWindow(now); err != nil {
		st.WindowOpen, st.WindowNote = false, err.Error()
	}
	return st
}

func engagementLine(e EngagementStatus) string {
	name := orNone(e.Name)
	if e.Client != "" {
		name += " for " + e.Client
	}
	switch {
	case !e.Authorised:
		return name + "; NO AUTHORISATION RECORDED, active scans are refused (sift-code engagement set self_owned true, or set reference & authorised_by)"
	case !e.WindowOpen:
		return name + "; testing window CLOSED, active scans are refused (" + e.WindowNote + ")"
	case e.WindowStart == "" && e.WindowEnd == "":
		return name + "; no testing window set (sift-code engagement set window_end DATE)"
	}
	return name + "; testing window open"
}

func nmapSettings(n config.NmapConfig) NmapSettings {
	scope := n.Scope
	if scope == nil {
		scope = []string{}
	}
	return NmapSettings{Scope: scope, RateLimit: n.RateLimitOr(), ScriptDir: sift.ResolveNmapDataDir(os.Getenv),
		Confinable: sandbox.Available(), HostNetwork: n.HostNetwork}
}

func batfishSettings(bf config.BatfishConfig) BatfishSettings {
	runtime := bf.Runtime
	if runtime == "" {
		runtime = "auto"
	}
	return BatfishSettings{Address: fmt.Sprintf("127.0.0.1:%d", bf.PortOr()), Runtime: runtime, Memory: bf.MemoryOr()}
}

func volatilitySettings(v config.VolatilityConfig) VolatilitySettings {
	runtime := v.Runtime
	if runtime == "" {
		runtime = "auto"
	}
	image := v.Image
	if image == "" {
		image = sift.VolatilityDefaultImage
	}
	found := false
	if v.SymbolsDir != "" {
		if info, err := os.Stat(v.SymbolsDir); err == nil && info.IsDir() {
			found = true
		}
	}
	return VolatilitySettings{
		Runtime:      runtime,
		Image:        image,
		Memory:       v.MemoryOr(),
		CPUs:         v.CPUsOr(),
		SymbolsDir:   v.SymbolsDir,
		SymbolsFound: found,
	}
}
