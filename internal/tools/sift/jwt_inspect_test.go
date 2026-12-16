package sift

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

func b64url(raw string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func jwtWithParts(t *testing.T, header, claims string, sig []byte) string {
	t.Helper()
	return b64url(header) + "." + b64url(claims) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func runJWT(t *testing.T, root, args string, now time.Time) (string, error) {
	t.Helper()
	tool := newJWTInspectTool(root)
	tool.now = func() time.Time { return now }
	return tool.Execute(context.Background(), json.RawMessage(args))
}

func TestJWTInspectFlagsNoneAndKeyHeaders(t *testing.T) {
	root := testenv.TempDir(t)
	token := jwtWithParts(t,
		`{"alg":"none","typ":"JWT","kid":"../../etc/passwd","jku":"https://keys.example/jwks.json","jwk":{"kty":"oct","k":"AA"}}`,
		`{"sub":"admin","exp":4102444800}`, nil)
	out, err := runJWT(t, root, `{"token":"`+token+`"}`, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"alg-none", "kid-suspicious", "key-url", "embedded-jwk", "exp-far-future", "unsigned (alg=none)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestJWTInspectVerifiesHMACSecret(t *testing.T) {
	root := testenv.TempDir(t)
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	header, claims := b64url(`{"alg":"HS256","typ":"JWT"}`), b64url(`{"sub":"alice","exp":1797465600}`)
	mac := hmac.New(sha256.New, []byte("correct-secret"))
	_, _ = mac.Write([]byte(header + "." + claims))
	token := header + "." + claims + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	good, err := runJWT(t, root, `{"token":"`+token+`","secret":"correct-secret"}`, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(good, "signature status: valid with the supplied secret (HS256)") || !strings.Contains(good, "findings: none") {
		t.Errorf("valid token output:\n%s", good)
	}
	bad, err := runJWT(t, root, `{"token":"`+token+`","secret":"wrong-secret"}`, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bad, "signature status: invalid with the supplied secret (HS256)") || !strings.Contains(bad, "signature-mismatch") {
		t.Errorf("wrong-secret output:\n%s", bad)
	}
}

func TestJWTInspectReadsPathAndConfinesIt(t *testing.T) {
	root := testenv.TempDir(t)
	token := jwtWithParts(t, `{"alg":"HS256"}`, `{"sub":"x","exp":1797465600}`, []byte{1, 2, 3})
	if err := os.WriteFile(filepath.Join(root, "token.txt"), []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runJWT(t, root, `{"path":"token.txt"}`, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	if err != nil || !strings.Contains(out, `"sub":"x"`) {
		t.Fatalf("path read: output=%q err=%v", out, err)
	}
	if _, err := runJWT(t, root, `{"path":"../outside.txt"}`, time.Now()); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Fatalf("outside path err = %v, want ErrPathOutsideWorkspace", err)
	}
	if _, err := runJWT(t, root, `{}`, time.Now()); !errors.Is(err, ErrJWTRejected) {
		t.Fatalf("empty args err = %v, want ErrJWTRejected", err)
	}
}

func TestJWTInspectReportsMalformedTokensWithoutFailing(t *testing.T) {
	root := testenv.TempDir(t)
	out, err := runJWT(t, root, `{"token":"not-a-jwt"}`, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"malformed", "expected 3 dot-separated segments", "alg-missing", "header-encoding"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
