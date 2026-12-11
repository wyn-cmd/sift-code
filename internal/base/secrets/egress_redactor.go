package secrets

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

// EgressRedactionOptions configures optional PII/network masking on top of
// standard secret redaction before tool output enters the LLM context.
type EgressRedactionOptions struct {
	MaskPrivateIPs bool
	MaskEmails     bool
}

// EgressRedactor deterministically replaces secrets (and optional PII/private
// IPs) with stable per-session placeholders such as [REDACTED:JWT:1]. Using
// stable placeholders preserves cross-turn correlation and DeepSeek prefix
// cache stability while preventing raw credentials from leaving the host.
type EgressRedactor struct {
	enabled atomic.Bool
	opts    EgressRedactionOptions

	mu       sync.Mutex
	seen     map[string]string // kind+"\x00"+raw -> placeholder
	counters map[string]int
	total    atomic.Int64
}

var (
	pemPrivateKeyPattern = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	genericKVSecretPat   = regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key))\b(\s*[:=]\s*['"]?)([^\s'",;]{8,})`)
	emailPattern         = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	rfc1918IPv4Pattern   = regexp.MustCompile(`\b(?:10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|172\.(?:1[6-9]|2\d|3[0-1])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b`)
)

// NewEgressRedactor returns a new session-scoped redactor.
func NewEgressRedactor(enabled bool, opts EgressRedactionOptions) *EgressRedactor {
	r := &EgressRedactor{
		opts:     opts,
		seen:     make(map[string]string),
		counters: make(map[string]int),
	}
	r.enabled.Store(enabled)
	return r
}

// Enabled reports whether redaction is currently active.
func (r *EgressRedactor) Enabled() bool {
	return r != nil && r.enabled.Load()
}

// SetEnabled toggles redaction on or off for subsequent tool results.
func (r *EgressRedactor) SetEnabled(enabled bool) {
	if r == nil {
		return
	}
	r.enabled.Store(enabled)
}

// Count returns the cumulative number of replacements performed by this redactor.
func (r *EgressRedactor) Count() int64 {
	if r == nil {
		return 0
	}
	return r.total.Load()
}

func (r *EgressRedactor) placeholder(kind, raw string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := kind + "\x00" + raw
	if p, ok := r.seen[key]; ok {
		r.total.Add(1)
		return p
	}
	r.counters[kind]++
	p := fmt.Sprintf("[REDACTED:%s:%d]", kind, r.counters[kind])
	r.seen[key] = p
	r.total.Add(1)
	return p
}

// Redact applies deterministic redaction to text if enabled. It returns the
// redacted text and the number of replacements made in this call.
func (r *EgressRedactor) Redact(text string) (string, int) {
	if r == nil || !r.enabled.Load() || text == "" {
		return text, 0
	}
	before := r.total.Load()
	out := text

	// 1. PEM private keys (multiline)
	out = pemPrivateKeyPattern.ReplaceAllStringFunc(out, func(m string) string {
		return r.placeholder("PRIVKEY", m)
	})

	// 2. JWTs
	out = jwtPattern.ReplaceAllStringFunc(out, func(m string) string {
		return r.placeholder("JWT", m)
	})

	// 3. Cloud / SaaS tokens
	out = awsAccessKeyPattern.ReplaceAllStringFunc(out, func(m string) string {
		return r.placeholder("AWS_KEY", m)
	})
	out = githubTokenPattern.ReplaceAllStringFunc(out, func(m string) string {
		return r.placeholder("GH_TOKEN", m)
	})
	out = openAIKeyPattern.ReplaceAllStringFunc(out, func(m string) string {
		return r.placeholder("API_KEY", m)
	})
	out = slackTokenPattern.ReplaceAllStringFunc(out, func(m string) string {
		return r.placeholder("SLACK_TOKEN", m)
	})

	// 4. Bearer tokens (preserve "Bearer " prefix)
	out = bearerTokenPattern.ReplaceAllStringFunc(out, func(m string) string {
		sub := bearerTokenPattern.FindStringSubmatch(m)
		if len(sub) < 2 || strings.HasPrefix(sub[1], "[REDACTED:") {
			return m
		}
		prefix := m[:len(m)-len(sub[1])]
		return prefix + r.placeholder("BEARER", sub[1])
	})

	// 5. URL userinfo credentials (scheme://user:pass@host)
	out = urlUserInfoPattern.ReplaceAllStringFunc(out, func(m string) string {
		sub := urlUserInfoPattern.FindStringSubmatch(m)
		if len(sub) < 3 || strings.HasPrefix(sub[2], "[REDACTED:") {
			return m
		}
		return sub[1] + r.placeholder("URL_CRED", sub[2]) + "@"
	})

	// 6. Generic key=value / key: value secrets
	out = genericKVSecretPat.ReplaceAllStringFunc(out, func(m string) string {
		sub := genericKVSecretPat.FindStringSubmatch(m)
		if len(sub) < 4 || strings.HasPrefix(sub[3], "[REDACTED:") {
			return m
		}
		return sub[1] + sub[2] + r.placeholder("SECRET", sub[3])
	})

	// 7. Optional PII / private IP masking
	if r.opts.MaskEmails {
		out = emailPattern.ReplaceAllStringFunc(out, func(m string) string {
			return r.placeholder("EMAIL", m)
		})
	}
	if r.opts.MaskPrivateIPs {
		out = rfc1918IPv4Pattern.ReplaceAllStringFunc(out, func(m string) string {
			return r.placeholder("PRIV_IP", m)
		})
	}

	return out, int(r.total.Load() - before)
}
