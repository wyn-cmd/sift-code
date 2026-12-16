//go:build realbin

package sift

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

// The key is only worth having if a model's own shell cannot read it. The
// deny-read root the assembly adds for the engagement directory must stop cat.
// The key sits under the user's cache, not /tmp, which the sandbox makes private.
func TestRealBinSandboxHidesTheLedgerKeyFromACommand(t *testing.T) {
	needBin(t, "cat")
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skip("no user cache directory")
	}
	keys, err := os.MkdirTemp(cache, "sift-realbin-key-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(keys) })
	keys = filepath.Join(keys, "engagement")
	root := testenv.TempDir(t)
	UseLedgerKeyDir(root, keys)
	if err := newLedger(root).append(LedgerEntry{Kind: LedgerTool, Tool: "a"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(keys, ledgerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(raw))

	host := realHost(t, root)
	if host.sb.Mode == "" {
		t.Skip("no OS sandbox here")
	}
	read := func(forbid []string) string {
		spec := host.sb
		spec.ForbidReadRoots = forbid
		spec.Network = false
		res, err := host.runUnder(context.Background(), spec, "cat", []string{filepath.Join(keys, ledgerKeyFile)}, nil, 20*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return string(res.stdout) + res.stderr
	}
	if out := read(nil); !strings.Contains(out, key) {
		t.Fatalf("control: a sandboxed command without the deny root must read the key, got %q", out)
	}
	if out := read([]string{keys}); strings.Contains(out, key) {
		t.Fatalf("the key was readable through the deny root: %q", out)
	}
}
