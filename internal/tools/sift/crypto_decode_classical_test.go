package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func runCryptoClassical(t *testing.T, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	out, err := newCryptoDecodeTool(".").Execute(context.Background(), raw)
	if err != nil {
		t.Fatalf("crypto_decode %v: %v", args, err)
	}
	return out
}

func TestCryptoClassicalDecoders(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"morse", map[string]any{"op": "morse", "text": ".... . .-.. .-.. --- / .-- --- .-. .-.. -.."}, "hello world"},
		{"bacon", map[string]any{"op": "bacon", "text": "AABBB AABAA ABABB ABABB ABBBA"}, "HELLO"},
		{"binary", map[string]any{"op": "binary", "text": "01001000 01101001"}, "Hi"},
		{"atbash", map[string]any{"op": "atbash", "text": "Uozt{svool}"}, "Flag{hello}"},
		{"vigenere", map[string]any{"op": "vigenere", "text": "LXFOPV EF", "key": "LEMON"}, "ATTACK AT"},
		{"reverse", map[string]any{"op": "reverse", "text": "!olleh"}, "hello!"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := runCryptoClassical(t, tc.args)
			if !strings.Contains(out, tc.want) {
				t.Fatalf("%s output = %q, want %q", tc.name, out, tc.want)
			}
		})
	}
}

func TestCryptoClassicalRejectsBadInput(t *testing.T) {
	for _, args := range []map[string]any{
		{"op": "morse", "text": "xx"},
		{"op": "bacon", "text": "AAA"},
		{"op": "binary", "text": "0101"},
		{"op": "vigenere", "text": "abc", "key": ""},
	} {
		raw, _ := json.Marshal(args)
		if _, err := newCryptoDecodeTool(".").Execute(context.Background(), raw); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}
