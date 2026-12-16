package sift

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ErrJWTRejected means jwt_inspect had no token to analyse or unsafe input.
var ErrJWTRejected = errors.New("jwt inspect refused")

// jwtInspectTool decodes a JWS/JWT offline & reports structural weaknesses;
// it forges no tokens and verifies no external key, only an optional HMAC
// secret supplied by the caller.
type jwtInspectTool struct {
	root string
	now  func() time.Time
}

func newJWTInspectTool(root string) *jwtInspectTool {
	return &jwtInspectTool{root: root, now: time.Now}
}

func (t *jwtInspectTool) Name() string   { return "jwt_inspect" }
func (t *jwtInspectTool) ReadOnly() bool { return true }
func (t *jwtInspectTool) Description() string {
	return "Offline JWT (JWS) inspection of a token string or workspace file: decodes the header, claims & signature length, flags alg=none, embedded or remote key headers (jwk, jku, x5u), path or query characters in kid, missing or far-future expiry, not-before & issued-at anomalies, and checks an HS256/HS384/HS512 signature when an HMAC secret is supplied. Static analysis only; it forges no tokens and trusts no key header."
}

func (t *jwtInspectTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "token": { "type": "string", "description": "Compact JWS/JWT (header.payload.signature)." },
    "path": { "type": "string", "description": "Workspace-relative file holding the token; used when token is unset." },
    "secret": { "type": "string", "description": "Optional HMAC secret to check an HS256/HS384/HS512 signature." },
    "max_bytes": { "type": "integer", "description": "Input bytes to read when path is used (default 65536, max 1048576)." }
  }
}`)
}

const jwtMaxInput = 1 << 20

type jwtFinding struct {
	severity string
	code     string
	detail   string
}

type jwtTimeStatus struct {
	claim string
	at    time.Time
	note  string
}

func (t *jwtInspectTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Token    string `json:"token"`
		Path     string `json:"path"`
		Secret   string `json:"secret"`
		MaxBytes int    `json:"max_bytes"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("jwt_inspect: invalid args: %w", err)
	}
	token := strings.TrimSpace(args.Token)
	if token == "" && strings.TrimSpace(args.Path) != "" {
		rel, err := scannerHost{root: t.root}.confine(args.Path, "")
		if err != nil {
			return "", fmt.Errorf("jwt_inspect: %w", err)
		}
		data, err := readFileLimited(t.root, rel, clampCount(args.MaxBytes, 65536, jwtMaxInput))
		if err != nil {
			return "", fmt.Errorf("jwt_inspect: %w", err)
		}
		token = strings.Join(strings.Fields(strings.ToValidUTF8(string(data), "")), "")
	}
	if token == "" {
		return "", fmt.Errorf("%w: provide token or path", ErrJWTRejected)
	}
	if len(token) > jwtMaxInput {
		return "", fmt.Errorf("%w: token is over %d bytes", ErrJWTRejected, jwtMaxInput)
	}
	now := t.now().UTC()
	var b strings.Builder
	fmt.Fprintf(&b, "jwt_inspect (%d bytes):\n", len(token))
	renderJWT(&b, token, args.Secret, now)
	return capRender(b.String()), nil
}

func renderJWT(b *strings.Builder, token, secret string, now time.Time) {
	parts := strings.Split(token, ".")
	var findings []jwtFinding
	if len(parts) != 3 {
		findings = append(findings, jwtFinding{"high", "malformed", fmt.Sprintf("expected 3 dot-separated segments, got %d", len(parts))})
		for len(parts) < 3 {
			parts = append(parts, "")
		}
	}
	header, headerErr := decodeJWTObject(parts[0])
	claims, claimsErr := decodeJWTObject(parts[1])
	if headerErr != nil {
		findings = append(findings, jwtFinding{"medium", "header-encoding", "header is not base64url-encoded JSON: " + headerErr.Error()})
	}
	if claimsErr != nil {
		findings = append(findings, jwtFinding{"medium", "claims-encoding", "claims are not base64url-encoded JSON: " + claimsErr.Error()})
	}
	sig, sigErr := jwtBase64Decode(parts[2])
	if sigErr != nil && parts[2] != "" {
		findings = append(findings, jwtFinding{"medium", "signature-encoding", "signature is not valid base64url: " + sigErr.Error()})
	}

	fmt.Fprintf(b, "header: %s\n", jsonCompact(header))
	fmt.Fprintf(b, "claims: %s\n", jsonCompact(claims))
	fmt.Fprintf(b, "signature: %d bytes\n", len(sig))

	alg, _ := header["alg"].(string)
	findings = append(findings, jwtHeaderFindings(header, alg)...)
	findings = append(findings, jwtClaimFindings(claims, now)...)

	fmt.Fprintf(b, "signature status: %s\n", jwtSignatureStatus(parts, alg, sig, secret, &findings))
	fmt.Fprintf(b, "time checked: %s\n", now.Format(time.RFC3339))
	for _, st := range jwtTimeStatuses(claims, now) {
		fmt.Fprintf(b, "  %-3s %s %s\n", st.claim, st.at.Format(time.RFC3339), st.note)
	}

	if len(findings) == 0 {
		b.WriteString("findings: none\n")
		return
	}
	b.WriteString("findings:\n")
	slices.SortStableFunc(findings, func(a, b jwtFinding) int {
		return jwtSeverityRank(b.severity) - jwtSeverityRank(a.severity)
	})
	for _, f := range findings {
		fmt.Fprintf(b, "  - [%s] %s: %s\n", f.severity, f.code, f.detail)
	}
}

func jwtSeverityRank(s string) int {
	switch s {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func jwtBase64Decode(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(seg), "="))
}

func decodeJWTObject(seg string) (map[string]any, error) {
	if strings.TrimSpace(seg) == "" {
		return map[string]any{}, nil
	}
	raw, err := jwtBase64Decode(seg)
	if err != nil {
		return map[string]any{}, fmt.Errorf("base64url: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return map[string]any{}, fmt.Errorf("json: %w", err)
	}
	if obj == nil {
		return map[string]any{}, fmt.Errorf("json value is not an object")
	}
	return obj, nil
}

func jsonCompact(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "(unrenderable)"
	}
	return string(raw)
}

func jwtHeaderFindings(header map[string]any, alg string) []jwtFinding {
	var out []jwtFinding
	if strings.TrimSpace(alg) == "" {
		out = append(out, jwtFinding{"high", "alg-missing", "header has no alg string; an unsecured token may be accepted as authenticated"})
	} else if strings.EqualFold(alg, "none") {
		out = append(out, jwtFinding{"high", "alg-none", "header declares alg=none (unsecured JWT); a server accepting it trusts an unsigned token"})
	} else if !slices.Contains([]string{"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}, alg) {
		out = append(out, jwtFinding{"low", "alg-unknown", fmt.Sprintf("alg %q is not a common JWS algorithm", alg)})
	}
	for _, name := range []string{"jku", "x5u"} {
		if v, ok := header[name]; ok {
			detail := fmt.Sprintf("header carries %s (%v); the server may fetch key material from that location", name, v)
			if s, ok := v.(string); ok {
				u, err := url.Parse(s)
				if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
					detail = fmt.Sprintf("header carries %s=%q; a remote key URL lets the signer choose key material", name, s)
				}
			}
			out = append(out, jwtFinding{"medium", "key-url", detail})
		}
	}
	if _, ok := header["jwk"]; ok {
		out = append(out, jwtFinding{"medium", "embedded-jwk", "header embeds a JWK; a verifier trusting it accepts a signer-chosen key"})
	}
	if kid, ok := header["kid"].(string); ok && kid != "" {
		if strings.Contains(kid, "..") || strings.ContainsAny(kid, "/\\'\"`;|$&\x00") {
			out = append(out, jwtFinding{"medium", "kid-suspicious", fmt.Sprintf("kid %q contains path or query/control characters; key lookup may read files or inject into a query", kid)})
		}
	}
	if crit, ok := header["crit"].([]any); ok && len(crit) > 0 {
		out = append(out, jwtFinding{"low", "crit-header", fmt.Sprintf("critical extension(s) declared: %s", jsonCompact(crit))})
	}
	return out
}

func jwtNumericDate(v any) (time.Time, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return time.Unix(i, 0).UTC(), true
		}
		if f, err := n.Float64(); err == nil {
			return time.Unix(int64(f), 0).UTC(), true
		}
	}
	return time.Time{}, false
}

func jwtClaimFindings(claims map[string]any, now time.Time) []jwtFinding {
	var out []jwtFinding
	exp, hasExp := jwtNumericDate(claims["exp"])
	if _, present := claims["exp"]; !present {
		out = append(out, jwtFinding{"low", "exp-missing", "no exp claim: the token does not expire on its own"})
	} else if !hasExp {
		out = append(out, jwtFinding{"low", "exp-type", "exp is not a numeric date"})
	} else {
		if exp.After(now.Add(365 * 24 * time.Hour)) {
			out = append(out, jwtFinding{"low", "exp-far-future", fmt.Sprintf("exp is %s, more than a year away", exp.Format(time.RFC3339))})
		}
	}
	if nbf, ok := jwtNumericDate(claims["nbf"]); ok && nbf.After(now) {
		out = append(out, jwtFinding{"low", "nbf-future", fmt.Sprintf("nbf is %s, after the check time", nbf.Format(time.RFC3339))})
	}
	if iat, ok := jwtNumericDate(claims["iat"]); ok {
		if iat.After(now.Add(5 * time.Minute)) {
			out = append(out, jwtFinding{"low", "iat-future", fmt.Sprintf("iat is %s, after the check time", iat.Format(time.RFC3339))})
		}
		if hasExp && !iat.Before(exp) {
			out = append(out, jwtFinding{"medium", "iat-after-exp", "iat is not earlier than exp"})
		}
	}
	if hasExp {
		if nbf, ok := jwtNumericDate(claims["nbf"]); ok && !nbf.Before(exp) {
			out = append(out, jwtFinding{"medium", "nbf-after-exp", "nbf is not earlier than exp, so the token is never valid"})
		}
	}
	return out
}

func jwtTimeStatuses(claims map[string]any, now time.Time) []jwtTimeStatus {
	var out []jwtTimeStatus
	for _, name := range []string{"iat", "nbf", "exp"} {
		v, present := claims[name]
		if !present {
			continue
		}
		at, ok := jwtNumericDate(v)
		if !ok {
			continue
		}
		note := "valid"
		if at.After(now) {
			dur := at.Sub(now).Round(time.Second).String()
			if name == "nbf" {
				note = "starts in " + dur
			} else {
				note = "in " + dur
			}
		} else if at.Before(now) {
			dur := now.Sub(at).Round(time.Second).String()
			switch name {
			case "exp":
				note = "expired (" + dur + " ago)"
			case "iat":
				note = "issued " + dur + " ago"
			default:
				note = dur + " ago"
			}
		}
		out = append(out, jwtTimeStatus{claim: name, at: at, note: note})
	}
	return out
}

func jwtSignatureStatus(parts []string, alg string, sig []byte, secret string, findings *[]jwtFinding) string {
	switch alg {
	case "HS256", "HS384", "HS512":
		if secret == "" {
			return "not checked (pass secret to verify HMAC)"
		}
		var newHash func() hash.Hash
		switch alg {
		case "HS256":
			newHash = sha256.New
		case "HS384":
			newHash = sha512.New384
		default:
			newHash = sha512.New
		}
		mac := hmac.New(newHash, []byte(secret))
		_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
		if subtle.ConstantTimeCompare(mac.Sum(nil), sig) == 1 {
			return "valid with the supplied secret (" + alg + ")"
		}
		*findings = append(*findings, jwtFinding{"high", "signature-mismatch", "HMAC signature does not match the supplied secret under " + alg})
		return "invalid with the supplied secret (" + alg + ")"
	case "none", "":
		return "unsigned (alg=none)"
	case "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA":
		if secret != "" {
			*findings = append(*findings, jwtFinding{"low", "secret-ignored", "secret supplied but " + alg + " is not an HMAC algorithm"})
		}
		return "not verified offline (asymmetric algorithm needs the public key)"
	}
	return "not verified (unknown algorithm)"
}
