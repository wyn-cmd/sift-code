package config

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// SiftConfig holds sift-code security and network tool settings. User/global only so a project file cannot point a tool at another server or credential.
type SiftConfig struct {
	SuzieQ     SuzieQConfig     `toml:"suzieq"`
	Batfish    BatfishConfig    `toml:"batfish"`
	Nuclei     NucleiConfig     `toml:"nuclei"`
	Nmap       NmapConfig       `toml:"nmap"`
	Sqli       SqliConfig       `toml:"sqli"`
	Ffuf       FfufConfig       `toml:"ffuf"`
	Zap        ZapConfig        `toml:"zap"`
	NetProbe   NetProbeConfig   `toml:"netprobe"`
	Engagement EngagementConfig `toml:"engagement"`
	Nornir     NornirConfig     `toml:"nornir"`
	Intel      IntelConfig      `toml:"intel"`
	Volatility VolatilityConfig `toml:"volatility"`
	Disk       DiskConfig       `toml:"disk"`
	Cloud      CloudConfig      `toml:"cloud"`
	Garak      GarakConfig      `toml:"garak"`
	Osint      OsintConfig      `toml:"osint"`
	OOB        OOBConfig        `toml:"oob"`
}

// OOBConfig configures the opt-in out-of-band callback listener oob_probe uses.
// User/global only; an empty listen_addr leaves the listener off.
type OOBConfig struct {
	ListenAddr    string `toml:"listen_addr"`
	PublicBaseURL string `toml:"public_base_url"`
}

// VolatilityConfig bounds volatility_inspect's isolated container runtime and
// optional local ISF symbol cache. User/global only so a project file cannot
// swap the container image or mount arbitrary host paths.
type VolatilityConfig struct {
	Runtime    string `toml:"runtime"`
	Image      string `toml:"image"`
	Memory     string `toml:"memory"`
	CPUs       string `toml:"cpus"`
	SymbolsDir string `toml:"symbols_dir"`
}

// MemoryOr is the Volatility container memory limit, 4g by default.
func (v VolatilityConfig) MemoryOr() string {
	if m := strings.TrimSpace(v.Memory); m != "" {
		return m
	}
	return "4g"
}

// CPUsOr is the Volatility container CPU limit, 2 by default.
func (v VolatilityConfig) CPUsOr() string {
	if c := strings.TrimSpace(v.CPUs); c != "" {
		return c
	}
	return "2"
}

// IntelConfig locates the exploitation feeds "sift-code intel update" caches.
type IntelConfig struct {
	Dir string `toml:"dir"`
}

// NornirConfig bounds the Nornir tools. Every device address must fall inside
// Scope; credentials come only from the named environment variables.
type NornirConfig struct {
	// Python is the interpreter of the venv "sift-code nornir setup" builds.
	Python      string   `toml:"python"`
	Scope       []string `toml:"scope"`
	UsernameEnv string   `toml:"username_env"`
	PasswordEnv string   `toml:"password_env"`
	SecretEnv   string   `toml:"secret_env"`
}

// GarakConfig bounds garak_scan. Scope lists the hosts, *.domains, addresses
// and CIDRs a scan may reach without asking; credentials come only from the
// named environment variable.
type GarakConfig struct {
	// Python is the interpreter of the venv "sift-code garak setup" builds.
	Python           string   `toml:"python"`
	Scope            []string `toml:"scope"`
	APIKeyEnv        string   `toml:"api_key_env"`
	ParallelRequests int      `toml:"parallel_requests"`
}

// OsintConfig bounds osint_lookup and subfinder_scan. Scope lists domains and
// hosts that may be enumerated without asking. API key fields name environment
// variables only; values are never stored in config.toml.
type OsintConfig struct {
	Scope                []string `toml:"scope"`
	RateLimit            int      `toml:"rate_limit"`
	ShodanKeyEnv         string   `toml:"shodan_key_env"`
	CensysKeyEnv         string   `toml:"censys_key_env"`
	GitHubTokenEnv       string   `toml:"github_token_env"`
	SecurityTrailsKeyEnv string   `toml:"securitytrails_key_env"`
}

// RateLimitOr is passive requests per second, 10 by default and never above 100.
func (o OsintConfig) RateLimitOr() int {
	switch {
	case o.RateLimit <= 0:
		return 10
	case o.RateLimit > 100:
		return 100
	}
	return o.RateLimit
}

// KeyEnvs returns the environment variable names for optional OSINT provider API keys.
func (o OsintConfig) KeyEnvs() (shodan, censys, github, securityTrails string) {
	pick := func(v, def string) string {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
		return def
	}
	return pick(o.ShodanKeyEnv, "SIFT_SHODAN_API_KEY"),
		pick(o.CensysKeyEnv, "SIFT_CENSYS_API_KEY"),
		pick(o.GitHubTokenEnv, "SIFT_GITHUB_TOKEN"),
		pick(o.SecurityTrailsKeyEnv, "SIFT_SECURITYTRAILS_API_KEY")
}

// KeyEnv names the environment variable holding the target endpoint API key,
// SIFT_GARAK_API_KEY by default.
func (g GarakConfig) KeyEnv() string {
	if k := strings.TrimSpace(g.APIKeyEnv); k != "" {
		return k
	}
	return "SIFT_GARAK_API_KEY"
}

// ParallelRequestsOr is concurrent probe requests, 4 by default and never above 16.
func (g GarakConfig) ParallelRequestsOr() int {
	switch {
	case g.ParallelRequests <= 0:
		return 4
	case g.ParallelRequests > 16:
		return 16
	}
	return g.ParallelRequests
}

// CredentialEnvs names the username, password and enable-secret variables.
func (n NornirConfig) CredentialEnvs() (user, pass, secret string) {
	pick := func(v, def string) string {
		if strings.TrimSpace(v) == "" {
			return def
		}
		return strings.TrimSpace(v)
	}
	return pick(n.UsernameEnv, "SIFT_NORNIR_USERNAME"), pick(n.PasswordEnv, "SIFT_NORNIR_PASSWORD"), pick(n.SecretEnv, "SIFT_NORNIR_SECRET")
}

// NucleiConfig bounds nuclei_scan. Scope lists the hosts, *.domains, addresses
// and CIDRs a scan may reach without asking; anything else needs a person.
type NucleiConfig struct {
	Scope     []string `toml:"scope"`
	RateLimit int      `toml:"rate_limit"`
}

// RateLimitOr is requests per second, 50 by default and never above 500.
func (n NucleiConfig) RateLimitOr() int {
	switch {
	case n.RateLimit <= 0:
		return 50
	case n.RateLimit > 500:
		return 500
	}
	return n.RateLimit
}

// NmapConfig bounds nmap_scan. Scope lists the hosts, *.domains, addresses
// and CIDRs a scan may reach without asking; anything else needs a person.
type NmapConfig struct {
	Scope     []string `toml:"scope"`
	RateLimit int      `toml:"rate_limit"`
	// HostNetwork lets nmap use the host network, which a connect scan needs; false refuses every scan.
	HostNetwork bool `toml:"host_network"`
}

// RateLimitOr is connection attempts per second, 100 by default and never above 1000.
func (n NmapConfig) RateLimitOr() int {
	switch {
	case n.RateLimit <= 0:
		return 100
	case n.RateLimit > 1000:
		return 1000
	}
	return n.RateLimit
}

// SqliConfig bounds sqli_check. Scope lists the hosts, *.domains, addresses
// and CIDRs a test may reach without asking; anything else needs a person.
type SqliConfig struct {
	Scope     []string `toml:"scope"`
	RateLimit int      `toml:"rate_limit"`
}

// RateLimitOr is requests per second, 5 by default and never above 100.
func (s SqliConfig) RateLimitOr() int {
	switch {
	case s.RateLimit <= 0:
		return 5
	case s.RateLimit > 100:
		return 100
	}
	return s.RateLimit
}

// FfufConfig bounds ffuf_fuzz. Scope lists the hosts, *.domains, addresses
// and CIDRs a fuzz run may reach without asking; anything else needs a person.
type FfufConfig struct {
	Scope     []string `toml:"scope"`
	RateLimit int      `toml:"rate_limit"`
}

// RateLimitOr is requests per second, 30 by default and never above 300.
func (f FfufConfig) RateLimitOr() int {
	switch {
	case f.RateLimit <= 0:
		return 30
	case f.RateLimit > 300:
		return 300
	}
	return f.RateLimit
}

// ZapConfig bounds web_crawl's ZAP backend: a PATH binary or a pinned
// container, both run once per call, never as a standing daemon.
type ZapConfig struct {
	Runtime   string   `toml:"runtime"`
	Memory    string   `toml:"memory"`
	Scope     []string `toml:"scope"`
	RateLimit int      `toml:"rate_limit"`
}

// NetProbeConfig bounds net_probe: the targets it may reach without asking, its
// request rate, & the DNS resolver dns checks ask (empty means the host's own).
type NetProbeConfig struct {
	Scope     []string `toml:"scope"`
	RateLimit int      `toml:"rate_limit"`
	Resolver  string   `toml:"resolver"`
	// HostNetwork allows ICMP ping, traceroute and mtr, which need the host
	// network because ICMP cannot go through the egress proxy; false refuses them.
	HostNetwork bool `toml:"host_network"`
}

// RateLimitOr is probes per second, 10 by default and never above 100.
func (n NetProbeConfig) RateLimitOr() int {
	switch {
	case n.RateLimit <= 0:
		return 10
	case n.RateLimit > 100:
		return 100
	}
	return n.RateLimit
}

// MemoryOr is the ZAP container memory limit, 2g by default.
func (z ZapConfig) MemoryOr() string {
	if m := strings.TrimSpace(z.Memory); m != "" {
		return m
	}
	return "2g"
}

// RateLimitOr is requests per second, 10 by default and never above 100.
func (z ZapConfig) RateLimitOr() int {
	switch {
	case z.RateLimit <= 0:
		return 10
	case z.RateLimit > 100:
		return 100
	}
	return z.RateLimit
}

// EngagementConfig describes the authorised test. The window is enforced: an
// active scan outside it is refused. The rest is recorded & printed in reports.
type EngagementConfig struct {
	Name         string `toml:"name"`
	Client       string `toml:"client"`
	Reference    string `toml:"reference"`
	AuthorisedBy string `toml:"authorised_by"`
	Tester       string `toml:"tester"`
	WindowStart  string `toml:"window_start"`
	WindowEnd    string `toml:"window_end"`
	// ReportTemplate is the visual template of a pentest report: classic, modern, midnight or mono.
	ReportTemplate string `toml:"report_template"`
	// ReportColour, ReportFont, ReportLogo & ReportSections brand a report on top of its template.
	ReportColour   string `toml:"report_colour"`
	ReportFont     string `toml:"report_font"`
	ReportLogo     string `toml:"report_logo"`
	ReportSections string `toml:"report_sections"`
	// SelfOwned is the user's attestation that the targets are their own, in place of a reference & signatory.
	SelfOwned bool `toml:"self_owned"`
	// Scope lists targets every active scanner may reach without asking.
	Scope []string `toml:"scope"`
	// MaxPerTarget caps active scans running against one target at once, across every scanner & agent; 0 is the default.
	MaxPerTarget int `toml:"max_per_target"`
}

// EngagementFields lists the keys of [sift.engagement] in display order.
var EngagementFields = []string{"name", "client", "reference", "authorised_by", "tester", "window_start", "window_end", "report_template", "report_colour", "report_font", "report_logo", "report_sections"}

// Record merges what the user entered into the engagement; a blank value keeps what is recorded.
func (e *EngagementConfig) Record(selfOwned bool, reference, authorisedBy, client, name string) {
	e.SelfOwned = selfOwned
	for _, f := range []struct {
		dst *string
		val string
	}{{&e.Reference, reference}, {&e.AuthorisedBy, authorisedBy}, {&e.Client, client}, {&e.Name, name}} {
		if f.val != "" {
			*f.dst = f.val
		}
	}
}

// Field returns a pointer to the named key, or nil for an unknown one.
func (e *EngagementConfig) Field(key string) *string {
	switch key {
	case "name":
		return &e.Name
	case "client":
		return &e.Client
	case "reference":
		return &e.Reference
	case "authorised_by":
		return &e.AuthorisedBy
	case "tester":
		return &e.Tester
	case "window_start":
		return &e.WindowStart
	case "window_end":
		return &e.WindowEnd
	case "report_template":
		return &e.ReportTemplate
	case "report_colour":
		return &e.ReportColour
	case "report_font":
		return &e.ReportFont
	case "report_logo":
		return &e.ReportLogo
	case "report_sections":
		return &e.ReportSections
	}
	return nil
}

// scanScopeSections names the [sift.*] section holding each active scanner's scope list.
var scanScopeSections = map[string]string{"nuclei_scan": "nuclei", "nmap_scan": "nmap", "sqli_check": "sqli", "ffuf_fuzz": "ffuf", "web_crawl": "zap", "net_probe": "netprobe", "prowler_scan": "cloud", "garak_scan": "garak", "osint_lookup": "osint", "subfinder_scan": "osint"}

// ScanScopeKey is the settings key of an active scanner's scope list, or "" for a tool without one.
func ScanScopeKey(scanner string) string {
	if section, ok := scanScopeSections[scanner]; ok {
		return "sift." + section + ".scope"
	}
	return ""
}

// ScanScope is the scope list an active scanner reads, or nil for a tool without one.
func (s *SiftConfig) ScanScope(scanner string) *[]string {
	switch scanner {
	case "nuclei_scan":
		return &s.Nuclei.Scope
	case "nmap_scan":
		return &s.Nmap.Scope
	case "sqli_check":
		return &s.Sqli.Scope
	case "ffuf_fuzz":
		return &s.Ffuf.Scope
	case "web_crawl":
		return &s.Zap.Scope
	case "net_probe":
		return &s.NetProbe.Scope
	case "prowler_scan":
		return &s.Cloud.Scope
	case "garak_scan":
		return &s.Garak.Scope
	case "osint_lookup", "subfinder_scan":
		return &s.Osint.Scope
	}
	return nil
}

// BatfishConfig shapes the local Batfish container batfish_query starts. The
// container always publishes on 127.0.0.1; only the port is the user's to move.
type BatfishConfig struct {
	Runtime string `toml:"runtime"`
	Port    int    `toml:"port"`
	Memory  string `toml:"memory"`
}

// PortOr is the host port, 9996 by default.
func (b BatfishConfig) PortOr() int {
	if b.Port > 0 {
		return b.Port
	}
	return 9996
}

// MemoryOr is the container memory limit, 8g by default.
func (b BatfishConfig) MemoryOr() string {
	if m := strings.TrimSpace(b.Memory); m != "" {
		return m
	}
	return "8g"
}

// SuzieQConfig points suzieq_query at a SuzieQ REST server. The API key is read from the environment variable APIKeyEnv names and never stored here.
type SuzieQConfig struct {
	URL       string `toml:"url"`
	APIKeyEnv string `toml:"api_key_env"`
	VerifyTLS *bool  `toml:"verify_tls"`
}

// KeyEnv is the variable holding the API key, SUZIEQ_API_KEY by default.
func (s SuzieQConfig) KeyEnv() string {
	if k := strings.TrimSpace(s.APIKeyEnv); k != "" {
		return k
	}
	return "SUZIEQ_API_KEY"
}

// TLSVerified reports whether the server certificate is checked (default true).
func (s SuzieQConfig) TLSVerified() bool { return s.VerifyTLS == nil || *s.VerifyTLS }

func cloneSift(s SiftConfig) SiftConfig {
	s.Nuclei.Scope = slices.Clone(s.Nuclei.Scope)
	s.Nmap.Scope = slices.Clone(s.Nmap.Scope)
	s.Sqli.Scope = slices.Clone(s.Sqli.Scope)
	s.Zap.Scope = slices.Clone(s.Zap.Scope)
	s.NetProbe.Scope = slices.Clone(s.NetProbe.Scope)
	s.Cloud.Scope = slices.Clone(s.Cloud.Scope)
	s.Garak.Scope = slices.Clone(s.Garak.Scope)
	s.Osint.Scope = slices.Clone(s.Osint.Scope)
	s.Nornir.Scope = slices.Clone(s.Nornir.Scope)
	s.Engagement.Scope = slices.Clone(s.Engagement.Scope)
	if s.SuzieQ.VerifyTLS != nil {
		v := *s.SuzieQ.VerifyTLS
		s.SuzieQ.VerifyTLS = &v
	}
	return s
}

// renderZap writes [sift.zap], split out of renderSift to keep its own
// complexity off that function's budget.
func renderZap(b *strings.Builder, z ZapConfig) {
	if len(z.Scope) == 0 && z.RateLimit == 0 && z.Runtime == "" && z.Memory == "" {
		return
	}
	b.WriteString("[sift.zap]   # targets web_crawl may reach without asking, user/global only\n")
	writeStringList(b, "scope", z.Scope)
	if z.RateLimit != 0 {
		fmt.Fprintf(b, "rate_limit = %d\n", z.RateLimit)
	}
	if z.Runtime != "" {
		fmt.Fprintf(b, "runtime = %q\n", z.Runtime)
	}
	if z.Memory != "" {
		fmt.Fprintf(b, "memory = %q\n", z.Memory)
	}
	b.WriteString("\n")
}

// renderNetProbe writes [sift.netprobe], split out of renderSift for its complexity budget.
func renderNetProbe(b *strings.Builder, n NetProbeConfig) {
	if len(n.Scope) == 0 && n.RateLimit == 0 && n.Resolver == "" && !n.HostNetwork {
		return
	}
	b.WriteString("[sift.netprobe]   # targets net_probe may reach without asking, user/global only\n")
	writeStringList(b, "scope", n.Scope)
	if n.RateLimit != 0 {
		fmt.Fprintf(b, "rate_limit = %d\n", n.RateLimit)
	}
	if n.Resolver != "" {
		fmt.Fprintf(b, "resolver = %q\n", n.Resolver)
	}
	if n.HostNetwork {
		b.WriteString("host_network = true\n")
	}
	b.WriteString("\n")
}

// renderSift writes [sift.*] for the user scope so saved settings survive full-file rewrites. The project scope never carries them.
func renderSift(b *strings.Builder, s SiftConfig) {
	renderSuzieQ(b, s.SuzieQ)
	if f := s.Batfish; f != (BatfishConfig{}) {
		b.WriteString("[sift.batfish]   # local container batfish_query starts, user/global only\n")
		if f.Runtime != "" {
			fmt.Fprintf(b, "runtime = %q\n", f.Runtime)
		}
		if f.Port != 0 {
			fmt.Fprintf(b, "port = %d\n", f.Port)
		}
		if f.Memory != "" {
			fmt.Fprintf(b, "memory = %q\n", f.Memory)
		}
		b.WriteString("\n")
	}
	if n := s.Nuclei; len(n.Scope) > 0 || n.RateLimit != 0 {
		b.WriteString("[sift.nuclei]   # targets nuclei_scan may reach without asking, user/global only\n")
		writeStringList(b, "scope", n.Scope)
		if n.RateLimit != 0 {
			fmt.Fprintf(b, "rate_limit = %d\n", n.RateLimit)
		}
		b.WriteString("\n")
	}
	if n := s.Nmap; len(n.Scope) > 0 || n.RateLimit != 0 || n.HostNetwork {
		b.WriteString("[sift.nmap]   # targets nmap_scan may reach without asking, user/global only\n")
		writeStringList(b, "scope", n.Scope)
		if n.RateLimit != 0 {
			fmt.Fprintf(b, "rate_limit = %d\n", n.RateLimit)
		}
		if n.HostNetwork {
			b.WriteString("host_network = true\n")
		}
		b.WriteString("\n")
	}
	if q := s.Sqli; len(q.Scope) > 0 || q.RateLimit != 0 {
		b.WriteString("[sift.sqli]   # targets sqli_check may reach without asking, user/global only\n")
		writeStringList(b, "scope", q.Scope)
		if q.RateLimit != 0 {
			fmt.Fprintf(b, "rate_limit = %d\n", q.RateLimit)
		}
		b.WriteString("\n")
	}
	if f := s.Ffuf; len(f.Scope) > 0 || f.RateLimit != 0 {
		b.WriteString("[sift.ffuf]   # targets ffuf_fuzz may reach without asking, user/global only\n")
		writeStringList(b, "scope", f.Scope)
		if f.RateLimit != 0 {
			fmt.Fprintf(b, "rate_limit = %d\n", f.RateLimit)
		}
		b.WriteString("\n")
	}
	renderZap(b, s.Zap)
	renderNetProbe(b, s.NetProbe)
	if e := s.Engagement; !reflect.DeepEqual(e, EngagementConfig{}) {
		b.WriteString("[sift.engagement]   # the authorised test: window is enforced, the rest is recorded in reports, user/global only\n")
		for _, k := range EngagementFields {
			if v := *e.Field(k); v != "" {
				fmt.Fprintf(b, "%s = %q\n", k, v)
			}
		}
		if e.SelfOwned {
			b.WriteString("self_owned = true\n")
		}
		writeStringList(b, "scope", e.Scope)
		if e.MaxPerTarget != 0 {
			fmt.Fprintf(b, "max_per_target = %d\n", e.MaxPerTarget)
		}
		b.WriteString("\n")
	}
	renderNornir(b, s.Nornir)
	if s.Intel.Dir != "" {
		b.WriteString("[sift.intel]   # exploitation feeds sift-code intel update caches, user/global only\n")
		fmt.Fprintf(b, "dir = %s\n\n", strconv.Quote(s.Intel.Dir))
	}
	if v := s.Volatility; v != (VolatilityConfig{}) {
		b.WriteString("[sift.volatility]   # isolated Volatility 3 memory forensics container, user/global only\n")
		for _, kv := range [][2]string{{"runtime", v.Runtime}, {"image", v.Image}, {"memory", v.Memory}, {"cpus", v.CPUs}, {"symbols_dir", v.SymbolsDir}} {
			if kv[1] != "" {
				fmt.Fprintf(b, "%s = %s\n", kv[0], strconv.Quote(kv[1]))
			}
		}
		b.WriteString("\n")
	}
	renderDisk(b, s.Disk)
	renderCloud(b, s.Cloud)
	renderGarak(b, s.Garak)
	renderOsint(b, s.Osint)
	renderOOB(b, s.OOB)
}

func renderOOB(b *strings.Builder, o OOBConfig) {
	if strings.TrimSpace(o.ListenAddr) == "" && strings.TrimSpace(o.PublicBaseURL) == "" {
		return
	}
	b.WriteString("[sift.oob]   # opt-in out-of-band callback listener for oob_probe, user/global only\n")
	if o.ListenAddr != "" {
		fmt.Fprintf(b, "listen_addr = %q\n", o.ListenAddr)
	}
	if o.PublicBaseURL != "" {
		fmt.Fprintf(b, "public_base_url = %q\n", o.PublicBaseURL)
	}
	b.WriteString("\n")
}

func renderOsint(b *strings.Builder, o OsintConfig) {
	if reflect.DeepEqual(o, OsintConfig{}) {
		return
	}
	b.WriteString("[sift.osint]   # targets osint_lookup and subfinder_scan may enumerate without asking, user/global only\n")
	writeStringList(b, "scope", o.Scope)
	if o.RateLimit != 0 {
		fmt.Fprintf(b, "rate_limit = %d\n", o.RateLimit)
	}
	for _, kv := range [][2]string{
		{"shodan_key_env", o.ShodanKeyEnv},
		{"censys_key_env", o.CensysKeyEnv},
		{"github_token_env", o.GitHubTokenEnv},
		{"securitytrails_key_env", o.SecurityTrailsKeyEnv},
	} {
		if kv[1] != "" {
			fmt.Fprintf(b, "%s = %s\n", kv[0], strconv.Quote(kv[1]))
		}
	}
	b.WriteString("\n")
}

func renderGarak(b *strings.Builder, g GarakConfig) {
	if reflect.DeepEqual(g, GarakConfig{}) {
		return
	}
	b.WriteString("[sift.garak]   # targets garak_scan may reach without asking, user/global only\n")
	if g.Python != "" {
		fmt.Fprintf(b, "python = %s\n", strconv.Quote(g.Python))
	}
	if g.APIKeyEnv != "" {
		fmt.Fprintf(b, "api_key_env = %s\n", strconv.Quote(g.APIKeyEnv))
	}
	if g.ParallelRequests != 0 {
		fmt.Fprintf(b, "parallel_requests = %d\n", g.ParallelRequests)
	}
	writeStringList(b, "scope", g.Scope)
	b.WriteString("\n")
}

func renderNornir(b *strings.Builder, n NornirConfig) {
	if reflect.DeepEqual(n, NornirConfig{}) {
		return
	}
	b.WriteString("[sift.nornir]   # devices the Nornir tools may reach, user/global only\n")
	for _, kv := range [][2]string{{"python", n.Python}, {"username_env", n.UsernameEnv}, {"password_env", n.PasswordEnv}, {"secret_env", n.SecretEnv}} {
		if kv[1] != "" {
			fmt.Fprintf(b, "%s = %s\n", kv[0], strconv.Quote(kv[1]))
		}
	}
	writeStringList(b, "scope", n.Scope)
	b.WriteString("\n")
}

func writeStringList(b *strings.Builder, key string, list []string) {
	if len(list) == 0 {
		return
	}
	quoted := make([]string, len(list))
	for i, s := range list {
		quoted[i] = strconv.Quote(s)
	}
	fmt.Fprintf(b, "%s = [%s]\n", key, strings.Join(quoted, ", "))
}

func renderSuzieQ(b *strings.Builder, q SuzieQConfig) {
	if q.URL == "" && q.APIKeyEnv == "" && q.VerifyTLS == nil {
		return
	}
	b.WriteString("[sift.suzieq]   # suzieq_query REST server; user/global only\n")
	if q.URL != "" {
		fmt.Fprintf(b, "url = %q\n", q.URL)
	}
	if q.APIKeyEnv != "" {
		fmt.Fprintf(b, "api_key_env = %q\n", q.APIKeyEnv)
	}
	if q.VerifyTLS != nil {
		fmt.Fprintf(b, "verify_tls = %t\n", *q.VerifyTLS)
	}
	b.WriteString("\n")
}

func (h heldScope) narrowSift(c *Config) {
	if !reflect.DeepEqual(c.Sift.SuzieQ, h.sift.SuzieQ) {
		c.ignoreProject("sift.suzieq", fmt.Sprintf("url=%q", c.Sift.SuzieQ.URL), ProjectUserOnly)
	}
	if c.Sift.Batfish != h.sift.Batfish {
		c.ignoreProject("sift.batfish", fmt.Sprintf("runtime=%q port=%d", c.Sift.Batfish.Runtime, c.Sift.Batfish.Port), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Nuclei, h.sift.Nuclei) {
		c.ignoreProject("sift.nuclei", fmt.Sprintf("scope=%q", c.Sift.Nuclei.Scope), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Nmap, h.sift.Nmap) {
		c.ignoreProject("sift.nmap", fmt.Sprintf("scope=%q host_network=%v", c.Sift.Nmap.Scope, c.Sift.Nmap.HostNetwork), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Sqli, h.sift.Sqli) {
		c.ignoreProject("sift.sqli", fmt.Sprintf("scope=%q", c.Sift.Sqli.Scope), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Zap, h.sift.Zap) {
		c.ignoreProject("sift.zap", fmt.Sprintf("scope=%q", c.Sift.Zap.Scope), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.NetProbe, h.sift.NetProbe) {
		c.ignoreProject("sift.netprobe", fmt.Sprintf("scope=%q resolver=%q host_network=%v", c.Sift.NetProbe.Scope, c.Sift.NetProbe.Resolver, c.Sift.NetProbe.HostNetwork), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Engagement, h.sift.Engagement) {
		c.ignoreProject("sift.engagement", fmt.Sprintf("name=%q", c.Sift.Engagement.Name), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Nornir, h.sift.Nornir) {
		c.ignoreProject("sift.nornir", fmt.Sprintf("scope=%q python=%q", c.Sift.Nornir.Scope, c.Sift.Nornir.Python), ProjectUserOnly)
	}
	if c.Sift.Intel != h.sift.Intel {
		c.ignoreProject("sift.intel", fmt.Sprintf("dir=%q", c.Sift.Intel.Dir), ProjectUserOnly)
	}
	if c.Sift.Volatility != h.sift.Volatility {
		c.ignoreProject("sift.volatility", fmt.Sprintf("runtime=%q image=%q", c.Sift.Volatility.Runtime, c.Sift.Volatility.Image), ProjectUserOnly)
	}
	if c.Sift.Disk != h.sift.Disk {
		c.ignoreProject("sift.disk", fmt.Sprintf("runtime=%q tsk_image=%q plaso_image=%q", c.Sift.Disk.Runtime, c.Sift.Disk.TSKImage, c.Sift.Disk.PlasoImage), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Cloud, h.sift.Cloud) {
		c.ignoreProject("sift.cloud", fmt.Sprintf("scope=%q image=%q", c.Sift.Cloud.Scope, c.Sift.Cloud.Image), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Garak, h.sift.Garak) {
		c.ignoreProject("sift.garak", fmt.Sprintf("scope=%q python=%q", c.Sift.Garak.Scope, c.Sift.Garak.Python), ProjectUserOnly)
	}
	if !reflect.DeepEqual(c.Sift.Osint, h.sift.Osint) {
		c.ignoreProject("sift.osint", fmt.Sprintf("scope=%q rate_limit=%d", c.Sift.Osint.Scope, c.Sift.Osint.RateLimit), ProjectUserOnly)
	}
	if c.Sift.OOB != h.sift.OOB {
		c.ignoreProject("sift.oob", fmt.Sprintf("listen_addr=%q public_base_url=%q", c.Sift.OOB.ListenAddr, c.Sift.OOB.PublicBaseURL), ProjectUserOnly)
	}
	c.Sift = cloneSift(h.sift)
}
