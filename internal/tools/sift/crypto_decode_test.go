package sift

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func runCrypto(t *testing.T, root string, args map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(args)
	out, err := newCryptoDecodeTool(root).Execute(context.Background(), raw)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out
}

func TestCryptoDetectFindsAFlagUnderBase64(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("flag{b64_works}"))
	out := runCrypto(t, testenv.TempDir(t), map[string]any{"text": enc})
	for _, want := range []string{"charset: base64 alphabet", "base64:", "flag{b64_works}", "flag-like", "index of coincidence"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}

func TestCryptoRotBruteMarksTheShiftThatYieldsTheFlag(t *testing.T) {
	out := runCrypto(t, testenv.TempDir(t), map[string]any{"text": "synt{ebg_guvegrra}", "op": "rot"})
	if !strings.Contains(out, "ROT13 flag{rot_thirteen}  <-- flag-like") {
		t.Fatalf("rot brute:\n%s", out)
	}
	if got := runCrypto(t, testenv.TempDir(t), map[string]any{"text": "abc", "op": "rot", "key": "-1"}); !strings.Contains(got, "zab") {
		t.Fatalf("negative shift:\n%s", got)
	}
}

func TestCryptoXorRecoversSingleByteKeyFromAFile(t *testing.T) {
	root := testenv.TempDir(t)
	plain := []byte("the answer here is flag{xor_single_byte} and that is the end")
	ct := make([]byte, len(plain))
	for i, c := range plain {
		ct[i] = c ^ 0x42
	}
	if err := os.WriteFile(filepath.Join(root, "ct.bin"), ct, 0o600); err != nil {
		t.Fatal(err)
	}
	out := runCrypto(t, root, map[string]any{"path": "ct.bin", "op": "xor"})
	first := strings.SplitN(strings.SplitN(out, "\n", 3)[1], "\n", 2)[0]
	if !strings.Contains(first, "key 0x42") || !strings.Contains(first, "flag-like") {
		t.Fatalf("best candidate should be key 0x42:\n%s", out)
	}
	keyed := runCrypto(t, root, map[string]any{"path": "ct.bin", "op": "xor", "key": "0x42"})
	if !strings.Contains(keyed, "flag{xor_single_byte}") {
		t.Fatalf("keyed xor:\n%s", keyed)
	}
}

func TestCryptoDecodersAndHashShapes(t *testing.T) {
	root := testenv.TempDir(t)
	cases := []struct {
		op, in, want string
	}{
		{"base58", "StV1DL6CwTryKyV", "hello world"},
		{"hex", "66 6c 61 67", "flag"},
		{"base32", "MZWGCZY=", "flag"},
		{"url", "flag%7Burl%7D", "flag{url}"},
		{"hashid", "d41d8cd98f00b204e9800998ecf8427e", "MD5"},
		{"hashid", "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123", "bcrypt"},
		{"frequency", "eeee tt a", "0x65 \"e\" x4"},
	}
	for _, c := range cases {
		if out := runCrypto(t, root, map[string]any{"text": c.in, "op": c.op}); !strings.Contains(out, c.want) {
			t.Errorf("%s(%q): missing %q in:\n%s", c.op, c.in, c.want, out)
		}
	}
}

func TestCryptoRefusesBadInput(t *testing.T) {
	root := testenv.TempDir(t)
	for _, raw := range []string{`{}`, `{"text":"x","op":"nope"}`, `{"path":"../etc/passwd"}`, `{"text":"zz","op":"hex"}`} {
		if _, err := newCryptoDecodeTool(root).Execute(context.Background(), json.RawMessage(raw)); err == nil {
			t.Errorf("%s must be refused", raw)
		}
	}
}
