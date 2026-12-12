package serve

import (
	"crypto/rand"
	"encoding/base64"
)

// tokenByteLen is the launch token's entropy: 256 bits.
const tokenByteLen = 32

// authGate holds what a listener checks before the kernel sees a request: the
// Host allowlist, and the launch token a mutation from outside the process needs.
type authGate struct {
	token string
	hosts *hostAllowlist
}

func newAuthGate() *authGate {
	return &authGate{token: generateToken(), hosts: &hostAllowlist{}}
}

// Token returns the launch token.
func (ag *authGate) Token() string { return ag.token }

func generateToken() string {
	b := make([]byte, tokenByteLen)
	if _, err := rand.Read(b); err != nil {
		panic("serve/auth: crypto/rand.Read failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// AuthToken returns the launch token a client outside the process presents.
func (s *Server) AuthToken() string {
	if s.auth == nil {
		return ""
	}
	return s.auth.Token()
}
