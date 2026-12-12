package config

import (
	"fmt"
	"reflect"
	"strings"
)

// SiftConfig holds sift-code security and network tool settings. User/global only so a project file cannot point a tool at another server or credential.
type SiftConfig struct {
	SuzieQ SuzieQConfig `toml:"suzieq"`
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

// renderSift writes [sift.suzieq] for the user scope so a saved server survives full-file rewrites. The project scope never carries it.
func renderSift(b *strings.Builder, s SiftConfig) {
	q := s.SuzieQ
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
	if !reflect.DeepEqual(c.Sift, h.sift) {
		c.ignoreProject("sift.suzieq", fmt.Sprintf("url=%q", c.Sift.SuzieQ.URL), ProjectUserOnly)
		c.Sift = cloneSift(h.sift)
	}
}
