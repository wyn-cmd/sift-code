package config

import (
	"fmt"
	"reflect"
	"strings"
)

// SiftConfig holds sift-code security and network tool settings. User/global only so a project file cannot point a tool at another server or credential.
type SiftConfig struct {
	SuzieQ  SuzieQConfig  `toml:"suzieq"`
	Batfish BatfishConfig `toml:"batfish"`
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
	if s.SuzieQ.VerifyTLS != nil {
		v := *s.SuzieQ.VerifyTLS
		s.SuzieQ.VerifyTLS = &v
	}
	return s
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
	c.Sift = cloneSift(h.sift)
}
