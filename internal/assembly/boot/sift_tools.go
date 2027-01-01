package boot

import (
	"path/filepath"

	"reasonix/internal/contract/config"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/sift"
)

// registerSift adds the triage, scanner and device tools of the hardened
// compositions. Scopes are read from the user config at call time, so a scope
// edited mid-session applies to the next call.
func registerSift(reg *tool.Registry, cfg *config.Config, root string, bash sandbox.Spec, roots config.Roots) {
	sift.UseLedgerKeyDir(root, roots.EngagementDir())
	ghidraCacheDir := ""
	zwordCacheDir := ""
	if base := roots.CacheDir(); base != "" {
		ghidraCacheDir = filepath.Join(base, "ghidra")
		zwordCacheDir = filepath.Join(base, "zword")
	}
	sq, nr := cfg.Sift.SuzieQ, cfg.Sift.Nornir
	userEnv, passEnv, secretEnv := nr.CredentialEnvs()
	keyEnv, awsSecretEnv, tokenEnv := cfg.Sift.Cloud.CredentialEnvs()
	sift.Register(reg, root, bash, sift.Endpoints{
		SuzieQ: sift.SuzieQEndpoint{URL: sq.URL, KeyEnv: sq.KeyEnv(), VerifyTLS: sq.TLSVerified(), Key: func() (string, bool) {
			r := config.ResolveCredentialForRoot(root, sq.KeyEnv())
			return r.Value, r.Set
		}},
		Batfish: sift.BatfishEndpoint{Runtime: cfg.Sift.Batfish.Runtime, Port: cfg.Sift.Batfish.PortOr(), Memory: cfg.Sift.Batfish.MemoryOr()},
		Nuclei: sift.NucleiEndpoint{RateLimit: cfg.Sift.Nuclei.RateLimitOr(), ListenSocket: listenEgressSocket,
			TemplatesDir: sift.ResolveNucleiTemplatesDir(sandbox.EffectiveGetenv(cfg.Tools.Shell.Env)),
			Scope:        func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Nuclei.Scope }},
		Nmap: sift.NmapEndpoint{RateLimit: cfg.Sift.Nmap.RateLimitOr(),
			DataDir:           sift.ResolveNmapDataDir(sandbox.EffectiveGetenv(cfg.Tools.Shell.Env)),
			HostNetwork:       func() bool { return config.LoadForEdit(roots.UserConfigPath()).Sift.Nmap.HostNetwork },
			Scope:             func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Nmap.Scope },
			ListenSocksSocket: listenSocks4EgressSocket},
		Sqli: sift.SqliEndpoint{RateLimit: cfg.Sift.Sqli.RateLimitOr(), ListenSocket: listenEgressSocket,
			Scope: func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Sqli.Scope }},
		Ffuf: sift.FfufEndpoint{RateLimit: cfg.Sift.Ffuf.RateLimitOr(), ListenSocket: listenEgressSocket,
			Scope: func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Ffuf.Scope }},
		WebCrawl: sift.WebCrawlEndpoint{RateLimit: cfg.Sift.Zap.RateLimitOr(), Runtime: cfg.Sift.Zap.Runtime, Memory: cfg.Sift.Zap.MemoryOr(), ListenSocket: listenEgressSocket,
			Scope: func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Zap.Scope }},
		NetProbe: sift.NetProbeEndpoint{RateLimit: cfg.Sift.NetProbe.RateLimitOr(),
			Scope:       func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.NetProbe.Scope },
			Resolver:    func() string { return config.LoadForEdit(roots.UserConfigPath()).Sift.NetProbe.Resolver },
			HostNetwork: func() bool { return config.LoadForEdit(roots.UserConfigPath()).Sift.NetProbe.HostNetwork }},
		Cloud: sift.CloudEndpoint{Runtime: cfg.Sift.Cloud.Runtime, Image: cfg.Sift.Cloud.Image, Memory: cfg.Sift.Cloud.MemoryOr(), CPUs: cfg.Sift.Cloud.CPUsOr(),
			Region: cfg.Sift.Cloud.RegionOr(), ListenSocket: listenEgressSocket,
			CredentialHint: keyEnv + " & " + awsSecretEnv + " (& " + tokenEnv + " for temporary credentials)",
			Scope:          func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Cloud.Scope },
			Credentials: func() (sift.CloudCredentials, bool) {
				k, s, t := config.ResolveCredentialForRoot(root, keyEnv), config.ResolveCredentialForRoot(root, awsSecretEnv), config.ResolveCredentialForRoot(root, tokenEnv)
				return sift.CloudCredentials{AccessKeyID: k.Value, SecretAccessKey: s.Value, SessionToken: t.Value}, k.Set && s.Set
			}},
		Engagement: sift.EngagementEndpoint{Settings: func() sift.EngagementSettings {
			return EngagementSettingsFrom(config.LoadForEdit(roots.UserConfigPath()).Sift.Engagement)
		}, Record: func(r sift.EngagementRecord) error { return recordEngagement(roots.UserConfigPath(), r) }},
		Nornir: sift.NornirEndpoint{Python: nr.Python, CredentialHint: userEnv + " and " + passEnv + " (and " + secretEnv + " for an enable secret)",
			Scope: func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Nornir.Scope },
			Credentials: func() (sift.NornirCredentials, bool) {
				u, p := config.ResolveCredentialForRoot(root, userEnv), config.ResolveCredentialForRoot(root, passEnv)
				s := config.ResolveCredentialForRoot(root, secretEnv)
				return sift.NornirCredentials{Username: u.Value, Password: p.Value, Secret: s.Value}, u.Set && p.Set
			}},
		Intel:    sift.IntelEndpoint{Dir: cfg.Sift.Intel.Dir},
		Trivy:    sift.TrivyEndpoint{CacheDir: sift.ResolveTrivyCacheDir(sandbox.EffectiveGetenv(cfg.Tools.Shell.Env))},
		OSV:      sift.OSVEndpoint{CacheDir: sift.ResolveOSVCacheDir(sandbox.EffectiveGetenv(cfg.Tools.Shell.Env))},
		Hayabusa: sift.HayabusaEndpoint{RulesDir: sift.ResolveHayabusaRulesDir(sandbox.EffectiveGetenv(cfg.Tools.Shell.Env))},
		Ghidra:   sift.GhidraEndpoint{Getenv: sandbox.EffectiveGetenv(cfg.Tools.Shell.Env), CacheDir: ghidraCacheDir},
		Zword:    sift.ZwordEndpoint{Getenv: sandbox.EffectiveGetenv(cfg.Tools.Shell.Env), CacheDir: zwordCacheDir},
		Volatility: sift.VolatilityEndpoint{
			Runtime:    cfg.Sift.Volatility.Runtime,
			Image:      cfg.Sift.Volatility.Image,
			Memory:     cfg.Sift.Volatility.MemoryOr(),
			CPUs:       cfg.Sift.Volatility.CPUsOr(),
			SymbolsDir: cfg.Sift.Volatility.SymbolsDir,
		},
		Disk: sift.DiskEndpoint{
			Runtime:    cfg.Sift.Disk.Runtime,
			TSKImage:   cfg.Sift.Disk.TSKImage,
			PlasoImage: cfg.Sift.Disk.PlasoImage,
			Memory:     cfg.Sift.Disk.MemoryOr(),
			CPUs:       cfg.Sift.Disk.CPUsOr(),
		},
		Garak: sift.GarakEndpoint{
			Python:           cfg.Sift.Garak.Python,
			ParallelRequests: cfg.Sift.Garak.ParallelRequestsOr(),
			APIKeyEnv:        cfg.Sift.Garak.KeyEnv(),
			ListenSocket:     listenEgressSocket,
			Scope:            func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Garak.Scope },
			APIKey: func() (string, bool) {
				r := config.ResolveCredentialForRoot(root, cfg.Sift.Garak.KeyEnv())
				return r.Value, r.Set
			},
		},
		Osint: sift.OsintEndpoint{
			RateLimit:    cfg.Sift.Osint.RateLimitOr(),
			ListenSocket: listenEgressSocket,
			Scope:        func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Osint.Scope },
			Resolver:     func() string { return config.LoadForEdit(roots.UserConfigPath()).Sift.NetProbe.Resolver },
		},
		OOB: sift.OOBEndpoint{Config: func() sift.OOBConfig {
			o := config.LoadForEdit(roots.UserConfigPath()).Sift.OOB
			return sift.OOBConfig{ListenAddr: o.ListenAddr, PublicBaseURL: o.PublicBaseURL}
		}},
		Browser: sift.BrowserEndpoint{
			Scope:      func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Zap.Scope },
			Executable: cfg.Browser.Executable,
			RateLimit:  cfg.Sift.Zap.RateLimitOr(),
		},
	})
}

// recordEngagement saves a form the user filled in. Blank optional fields keep what is already recorded.
func recordEngagement(path string, r sift.EngagementRecord) error {
	unlock := config.LockUserConfigEdits()
	defer unlock()
	cfg := config.LoadForEdit(path)
	cfg.Sift.Engagement.Record(r.SelfOwned, r.Reference, r.AuthorisedBy, r.Client, r.Name)
	return cfg.SaveTo(path)
}
