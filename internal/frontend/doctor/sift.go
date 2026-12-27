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
	GhidraHeadless   string                    `json:"ghidra_headless,omitempty"`
	SSHConfigExists  bool                      `json:"ssh_config_exists"`
	SuzieQ           SuzieQStatus              `json:"suzieq"`
	ReadOnlyMCP      []string                  `json:"read_only_mcp"`
	Batfish          BatfishSettings           `json:"batfish"`
	Nuclei           NucleiSettings            `json:"nuclei"`
	Nmap             NmapSettings              `json:"nmap"`
	Sqli             SqliSettings              `json:"sqli"`
	Zap              ZapSettings               `json:"zap"`
	NetProbe         NetProbeSettings          `json:"netprobe"`
	Engagement       EngagementStatus          `json:"engagement"`
	Nornir           NornirSettings            `json:"nornir"`
	Intel            sift.IntelStatus          `json:"intel"`
	Volatility       VolatilitySettings        `json:"volatility"`
	Disk             DiskSettings              `json:"disk"`
	Cloud            CloudSettings             `json:"cloud"`
	Garak            GarakSettings             `json:"garak"`
	Osint            OsintSettings             `json:"osint"`
	OOB              OOBSettings               `json:"oob"`
}

// OOBSettings is the opt-in out-of-band callback listener configuration.
type OOBSettings struct {
	ListenAddr    string `json:"listen_addr,omitempty"`
	PublicBaseURL string `json:"public_base_url,omitempty"`
	Enabled       bool   `json:"enabled"`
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

// DiskSettings is the [sift.disk] container configuration disk_inspect & plaso_timeline use.
type DiskSettings struct {
	Runtime    string `json:"runtime"`
	TSKImage   string `json:"tsk_image"`
	PlasoImage string `json:"plaso_image"`
	Memory     string `json:"memory"`
	CPUs       string `json:"cpus"`
}

// CloudSettings is what bounds prowler_scan: the user's account scope, its container & the credential variables.
type CloudSettings struct {
	Runtime  string   `json:"runtime"`
	Image    string   `json:"image"`
	Region   string   `json:"region"`
	Memory   string   `json:"memory"`
	CPUs     string   `json:"cpus"`
	Scope    []string `json:"scope"`
	CredsSet bool     `json:"creds_set"`
}

// NornirSettings is what bounds the Nornir device tools.
type NornirSettings struct {
	Python      string   `json:"python,omitempty"`
	PythonFound bool     `json:"python_found"`
	Scope       []string `json:"scope"`
	CredsSet    bool     `json:"credentials_set"`
}

// OsintSettings is what bounds osint_lookup and subfinder_scan.
type OsintSettings struct {
	Scope          []string `json:"scope"`
	RateLimit      int      `json:"rate_limit"`
	SubfinderFound bool     `json:"subfinder_found"`
}

// GarakSettings is what bounds garak_scan.
type GarakSettings struct {
	Python           string   `json:"python,omitempty"`
	PythonFound      bool     `json:"python_found"`
	Scope            []string `json:"scope"`
	ParallelRequests int      `json:"parallel_requests"`
	KeyEnv           string   `json:"api_key_env"`
	KeySet           bool     `json:"api_key_set"`
	Confinable       bool     `json:"confinable"`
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

// SqliSettings is what bounds sqli_check: the user's scope, its rate limit,
// and whether this host can confine a test.
type SqliSettings struct {
	Scope      []string `json:"scope"`
	RateLimit  int      `json:"rate_limit"`
	Confinable bool     `json:"confinable"`
}

// ZapSettings is what bounds web_crawl: the user's scope, its rate limit, &
// which backend (if any) answered when doctor sift last probed it.
type ZapSettings struct {
	Scope       []string `json:"scope"`
	RateLimit   int      `json:"rate_limit"`
	Memory      string   `json:"memory"`
	PathFound   string   `json:"path_found,omitempty"`
	Runtime     string   `json:"runtime,omitempty"`
	RuntimePath string   `json:"runtime_path,omitempty"`
	Confinable  bool     `json:"confinable"`
	NativeOnly  bool     `json:"native_only"`
}

// NetProbeSettings is what bounds net_probe: the user's scope, its rate limit, & the resolver dns checks ask.
type NetProbeSettings struct {
	Scope       []string `json:"scope"`
	RateLimit   int      `json:"rate_limit"`
	Resolver    string   `json:"resolver,omitempty"`
	HostNetwork bool     `json:"host_network,omitempty"`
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
	TargetCap   int    `json:"target_cap"`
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
	"tshark", "tcpdump", "ping", "traceroute", "mtr", "dig", "delv", "ss", "nft", "iptables", "wg",
	"semgrep", "trivy", "osv-scanner", "checkov", "hayabusa", "suricata", "zeek", "yara", "yr", "osqueryi", "gitleaks", "kube-bench", "nuclei", "nmap", "sqlmap", "ffuf",
	"objdump", "readelf", "nm", "binwalk", "exiftool", "steghide", "foremost", "radare2", "gdb", "john",
	"msfconsole", "msfvenom", "msfdb", "searchsploit", "ncat", "socat", "tmux", "gdb-multiarch", "lldb", "r2", "rizin",
	"ghidraRun", "analyzeHeadless", "cutter", "retdec-decompiler",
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
	ghidraHeadless, _ := sift.ResolveGhidraHeadless(os.Getenv)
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
		Sqli:             sqliSettings(cfg.Sift.Sqli),
		Zap:              zapSettings(cfg.Sift.Zap),
		NetProbe:         netProbeSettings(cfg.Sift.NetProbe),
		Engagement:       engagementStatus(cfg.Sift.Engagement, time.Now()),
		Nornir:           nornirSettings(cfg.Sift.Nornir),
		Intel:            sift.ProbeIntel(cfg.Sift.Intel.Dir),
		Volatility:       volatilitySettings(cfg.Sift.Volatility),
		Disk:             diskSettings(cfg.Sift.Disk),
		Cloud:            cloudSettings(cfg.Sift.Cloud),
		Garak:            garakSettings(cfg.Sift.Garak),
		Osint:            osintSettings(cfg.Sift.Osint),
		OOB:              OOBSettings{ListenAddr: cfg.Sift.OOB.ListenAddr, PublicBaseURL: cfg.Sift.OOB.PublicBaseURL, Enabled: strings.TrimSpace(cfg.Sift.OOB.ListenAddr) != ""},
		EgressRedaction:  cfg.Secrets.NormalizedEgressRedaction(),
		RedactPrivateIPs: cfg.Secrets.RedactPrivateIPs,
		RedactEmails:     cfg.Secrets.RedactEmails,
		WynCmdTools:      sift.DetectInstalledTools(),
		SystemTools:      sys,
		GhidraHeadless:   ghidraHeadless,
		SSHConfigExists:  sshExists,
	}
}

// RenderSiftText renders SiftReport in concise, terminal-friendly text.
func RenderSiftText(r SiftReport) string {
	var b strings.Builder
	b.WriteString("sift-code security & network diagnostics\n")
	fmt.Fprintf(&b, "  egress_redaction:   %s (private_ips=%v, emails=%v)\n", r.EgressRedaction, r.RedactPrivateIPs, r.RedactEmails)
	fmt.Fprintf(&b, "  ssh_config (~/.ssh/config): present=%v\n", r.SSHConfigExists)
	ghidra := "not found (set GHIDRA_INSTALL_DIR or put analyzeHeadless on PATH)"
	if r.GhidraHeadless != "" {
		ghidra = r.GhidraHeadless
	}
	fmt.Fprintf(&b, "  ghidra:             %s\n", ghidra)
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
	sqliScope := "empty, every target is asked about (sift-code sqli scope add ...)"
	if len(r.Sqli.Scope) > 0 {
		sqliScope = strings.Join(r.Sqli.Scope, ", ")
	}
	fmt.Fprintf(&b, "  sqli scope:         %s; %d requests/s; confinement available=%v\n", sqliScope, r.Sqli.RateLimit, r.Sqli.Confinable)
	zapScope := "empty, every target is asked about (sift-code zap scope add ...)"
	if len(r.Zap.Scope) > 0 {
		zapScope = strings.Join(r.Zap.Scope, ", ")
	}
	zapBackend := "native crawler only (no ZAP on PATH or container runtime found)"
	if r.Zap.PathFound != "" {
		zapBackend = "ZAP on PATH: " + r.Zap.PathFound
	} else if r.Zap.Runtime != "" {
		zapBackend = "ZAP via " + r.Zap.Runtime + " container (" + r.Zap.RuntimePath + ")"
	}
	fmt.Fprintf(&b, "  web_crawl scope:    %s; %d requests/s; %s\n", zapScope, r.Zap.RateLimit, zapBackend)
	fmt.Fprintf(&b, "  net_probe scope:    %s; %d probes/s; dns resolver %s; host network allowed=%v\n", scopeText(r.NetProbe.Scope, "sift-code netprobe scope add ..."), r.NetProbe.RateLimit, orDefault(r.NetProbe.Resolver, "this host's own"), r.NetProbe.HostNetwork)
	if r.Nornir.Python == "" {
		b.WriteString("  nornir:             not set up (sift-code nornir setup)\n")
	} else {
		fmt.Fprintf(&b, "  nornir:             %s (found=%v), device scope %v, credentials set=%v\n", r.Nornir.Python, r.Nornir.PythonFound, r.Nornir.Scope, r.Nornir.CredsSet)
	}
	if r.Garak.Python == "" {
		b.WriteString("  garak:              not set up (sift-code garak setup)\n")
	} else {
		fmt.Fprintf(&b, "  garak:              %s (found=%v), scope %s, %d parallel, key %s set=%v, confinement available=%v\n",
			r.Garak.Python, r.Garak.PythonFound, scopeText(r.Garak.Scope, "sift-code garak scope add ..."), r.Garak.ParallelRequests, r.Garak.KeyEnv, r.Garak.KeySet, r.Garak.Confinable)
	}
	fmt.Fprintf(&b, "  osint:              scope %s, %d req/s, subfinder found=%v\n",
		scopeText(r.Osint.Scope, "sift-code osint scope add ..."), r.Osint.RateLimit, r.Osint.SubfinderFound)
	if r.OOB.Enabled {
		fmt.Fprintf(&b, "  oob_probe:          listen %s, public_base_url %s\n", r.OOB.ListenAddr, orDefault(r.OOB.PublicBaseURL, "auto (loopback only)"))
	} else {
		b.WriteString("  oob_probe:          disabled (set [sift.oob] listen_addr in your user config)\n")
	}
	if r.Intel.Cached() {
		fmt.Fprintf(&b, "  exploit intel:      KEV %s, EPSS %s (refresh: sift-code intel update)\n", orNone(r.Intel.KEVVersion), orNone(r.Intel.EPSSDate))
	} else {
		b.WriteString("  exploit intel:      not cached (sift-code intel update)\n")
	}
	fmt.Fprintf(&b, "  volatility:         %s, runtime %s, limits %s RAM / %s CPUs (live state: sift-code volatility status)\n", r.Volatility.Image, r.Volatility.Runtime, r.Volatility.Memory, r.Volatility.CPUs)
	fmt.Fprintf(&b, "  prowler_scan:       aws account scope %s; credentials set=%v; image %s, region %s, runtime %s, limits %s RAM / %s CPUs (live state: sift-code cloud status)\n", scopeText(r.Cloud.Scope, "sift-code cloud scope add ACCOUNT"), r.Cloud.CredsSet, r.Cloud.Image, r.Cloud.Region, r.Cloud.Runtime, r.Cloud.Memory, r.Cloud.CPUs)
	fmt.Fprintf(&b, "  disk forensics:     sleuthkit %s, plaso %s, runtime %s, limits %s RAM / %s CPUs (live state: sift-code disk status)\n", r.Disk.TSKImage, r.Disk.PlasoImage, r.Disk.Runtime, r.Disk.Memory, r.Disk.CPUs)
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

func osintSettings(o config.OsintConfig) OsintSettings {
	_, err := exec.LookPath("subfinder")
	scope := o.Scope
	if scope == nil {
		scope = []string{}
	}
	return OsintSettings{
		Scope:          scope,
		RateLimit:      o.RateLimitOr(),
		SubfinderFound: err == nil,
	}
}

func garakSettings(g config.GarakConfig) GarakSettings {
	_, err := os.Stat(g.Python)
	keyEnv := g.KeyEnv()
	k := config.ResolveCredentialForRoot(".", keyEnv)
	scope := g.Scope
	if scope == nil {
		scope = []string{}
	}
	return GarakSettings{
		Python:           g.Python,
		PythonFound:      g.Python != "" && err == nil,
		Scope:            scope,
		ParallelRequests: g.ParallelRequestsOr(),
		KeyEnv:           keyEnv,
		KeySet:           k.Set && k.Value != "",
		Confinable:       sandbox.Available() && sandbox.EgressSupported(),
	}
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
	s := sift.EngagementSettings{Reference: e.Reference, AuthorisedBy: e.AuthorisedBy, SelfOwned: e.SelfOwned, WindowStart: e.WindowStart, WindowEnd: e.WindowEnd, MaxPerTarget: e.MaxPerTarget}
	st.SharedScope, st.TargetCap = len(e.Scope), s.TargetCap()
	if s.CheckAuthorised() == nil {
		st.Authorised, st.Authority = true, s.Authority()
	}
	if err := s.CheckWindow(now); err != nil {
		st.WindowOpen, st.WindowNote = false, err.Error()
	}
	return st
}

func engagementLine(e EngagementStatus) string {
	return fmt.Sprintf("%s; at most %d active scans per target at once", engagementState(e), e.TargetCap)
}

func engagementState(e EngagementStatus) string {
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

func sqliSettings(s config.SqliConfig) SqliSettings {
	scope := s.Scope
	if scope == nil {
		scope = []string{}
	}
	return SqliSettings{Scope: scope, RateLimit: s.RateLimitOr(), Confinable: sandbox.Available() && sandbox.EgressSupported()}
}

func netProbeSettings(n config.NetProbeConfig) NetProbeSettings {
	scope := n.Scope
	if scope == nil {
		scope = []string{}
	}
	return NetProbeSettings{Scope: scope, RateLimit: n.RateLimitOr(), Resolver: n.Resolver, HostNetwork: n.HostNetwork}
}

func scopeText(scope []string, hint string) string {
	if len(scope) == 0 {
		return "empty, every target is asked about (" + hint + ")"
	}
	return strings.Join(scope, ", ")
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func zapSettings(z config.ZapConfig) ZapSettings {
	scope := z.Scope
	if scope == nil {
		scope = []string{}
	}
	s := ZapSettings{Scope: scope, RateLimit: z.RateLimitOr(), Memory: z.MemoryOr(),
		Confinable: sandbox.Available() && sandbox.EgressSupported()}
	for _, name := range []string{"zap-baseline.py", "zap-full-scan.py", "zap.sh", "owasp-zap"} {
		if p, err := exec.LookPath(name); err == nil {
			s.PathFound = p
			break
		}
	}
	if runtimeName, path, err := sift.ProbeZapRuntime(z.Runtime); err == nil {
		s.Runtime, s.RuntimePath = runtimeName, path
	}
	s.NativeOnly = s.PathFound == "" && s.Runtime == ""
	return s
}

func batfishSettings(bf config.BatfishConfig) BatfishSettings {
	runtime := bf.Runtime
	if runtime == "" {
		runtime = "auto"
	}
	return BatfishSettings{Address: fmt.Sprintf("127.0.0.1:%d", bf.PortOr()), Runtime: runtime, Memory: bf.MemoryOr()}
}

func diskSettings(d config.DiskConfig) DiskSettings {
	return DiskSettings{
		Runtime:    orDefault(d.Runtime, "auto"),
		TSKImage:   orDefault(d.TSKImage, sift.DiskDefaultTSKImage),
		PlasoImage: orDefault(d.PlasoImage, sift.DiskDefaultPlasoImage),
		Memory:     d.MemoryOr(),
		CPUs:       d.CPUsOr(),
	}
}

func cloudSettings(c config.CloudConfig) CloudSettings {
	key, secret, _ := c.CredentialEnvs()
	scope := c.Scope
	if scope == nil {
		scope = []string{}
	}
	return CloudSettings{Runtime: orDefault(c.Runtime, "auto"), Image: orDefault(c.Image, sift.CloudDefaultImage), Region: c.RegionOr(), Memory: c.MemoryOr(), CPUs: c.CPUsOr(),
		Scope: scope, CredsSet: config.ResolveCredentialForRoot(".", key).Set && config.ResolveCredentialForRoot(".", secret).Set}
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
