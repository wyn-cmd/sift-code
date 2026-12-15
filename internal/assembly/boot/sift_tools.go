package boot

import (
	"slices"

	"reasonix/internal/contract/config"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/sandbox"
	"reasonix/internal/tools/sift"
)

// registerSift adds the triage, scanner and device tools of the hardened
// compositions. Scopes are read from the user config at call time, so a scope
// edited mid-session applies to the next call.
func registerSift(reg *tool.Registry, cfg *config.Config, root string, bash sandbox.Spec, roots config.Roots) {
	sq, nr := cfg.Sift.SuzieQ, cfg.Sift.Nornir
	userEnv, passEnv, secretEnv := nr.CredentialEnvs()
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
			DataDir:     sift.ResolveNmapDataDir(sandbox.EffectiveGetenv(cfg.Tools.Shell.Env)),
			HostNetwork: func() bool { return config.LoadForEdit(roots.UserConfigPath()).Sift.Nmap.HostNetwork },
			Scope:       func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Nmap.Scope }},
		Engagement: sift.EngagementEndpoint{Settings: func() sift.EngagementSettings {
			e := config.LoadForEdit(roots.UserConfigPath()).Sift.Engagement
			return sift.EngagementSettings{Name: e.Name, Client: e.Client, Reference: e.Reference, AuthorisedBy: e.AuthorisedBy,
				Tester: e.Tester, WindowStart: e.WindowStart, WindowEnd: e.WindowEnd, ReportTemplate: e.ReportTemplate,
				SelfOwned: e.SelfOwned, Scope: slices.Clone(e.Scope)}
		}, Record: func(r sift.EngagementRecord) error { return recordEngagement(roots.UserConfigPath(), r) }},
		Nornir: sift.NornirEndpoint{Python: nr.Python, CredentialHint: userEnv + " and " + passEnv + " (and " + secretEnv + " for an enable secret)",
			Scope: func() []string { return config.LoadForEdit(roots.UserConfigPath()).Sift.Nornir.Scope },
			Credentials: func() (sift.NornirCredentials, bool) {
				u, p := config.ResolveCredentialForRoot(root, userEnv), config.ResolveCredentialForRoot(root, passEnv)
				s := config.ResolveCredentialForRoot(root, secretEnv)
				return sift.NornirCredentials{Username: u.Value, Password: p.Value, Secret: s.Value}, u.Set && p.Set
			}},
		Intel: sift.IntelEndpoint{Dir: cfg.Sift.Intel.Dir},
		Trivy: sift.TrivyEndpoint{CacheDir: sift.ResolveTrivyCacheDir(sandbox.EffectiveGetenv(cfg.Tools.Shell.Env))},
		Volatility: sift.VolatilityEndpoint{
			Runtime:    cfg.Sift.Volatility.Runtime,
			Image:      cfg.Sift.Volatility.Image,
			Memory:     cfg.Sift.Volatility.MemoryOr(),
			CPUs:       cfg.Sift.Volatility.CPUsOr(),
			SymbolsDir: cfg.Sift.Volatility.SymbolsDir,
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
