package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

func TestEngagementKeyBacksUpAndRestoresTheLedgerKey(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	root := testenv.TempDir(t)
	t.Chdir(root)
	if code, _, e := runEngagement(t, "key", "export"); code != 1 || !strings.Contains(e, "no ledger key") {
		t.Fatalf("export before a key exists: exit %d: %s", code, e)
	}
	if code, out, _ := runEngagement(t, "key", "status"); code != 0 || !strings.Contains(out, "none yet") || !strings.Contains(out, "witness: none") || !strings.Contains(out, "report signing key: none yet") {
		t.Fatalf("status before a key exists: exit %d: %s", code, out)
	}
	if _, err := sift.ReportSigningPublicKey(config.EngagementDir()); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runEngagement(t, "key", "status"); code != 0 || !strings.Contains(out, "report signing key: present") {
		t.Fatalf("status with a signing key: exit %d: %s", code, out)
	}
	if code, _, e := runEngagement(t, "note", "first"); code != 0 {
		t.Fatalf("note exit %d: %s", code, e)
	}
	keyFile := filepath.Join(config.EngagementDir(), "ledger.key")
	if info, err := os.Stat(keyFile); err != nil || info.IsDir() {
		t.Fatalf("the first entry must create the key: %v", err)
	}
	if rel, err := filepath.Rel(root, keyFile); err == nil && !strings.HasPrefix(rel, "..") {
		t.Fatalf("the key must live outside the workspace, got %s", keyFile)
	}
	if code, out, _ := runEngagement(t, "key", "status"); code != 0 || !strings.Contains(out, "ledger key: present") || !strings.Contains(out, "entry 1") {
		t.Fatalf("status with a key: exit %d: %s", code, out)
	}
	if code, out, _ := runEngagement(t, "verify"); code != 0 || !strings.Contains(out, "keyed: every MAC verifies") {
		t.Fatalf("verify: exit %d: %s", code, out)
	}

	var out, errb bytes.Buffer
	if code := engagementKey([]string{"export"}, nil, &out, &errb); code != 0 || len(strings.TrimSpace(out.String())) != 64 {
		t.Fatalf("export: exit %d: %q %s", code, out.String(), errb.String())
	}
	backup := strings.TrimSpace(out.String())

	if code := engagementKey([]string{"import"}, strings.NewReader(backup), &out, &errb); code != 1 {
		t.Fatalf("an import over a key must be refused, exit %d", code)
	}
	if code := engagementKey([]string{"import", "--force"}, strings.NewReader("not hex"), &out, &errb); code != 1 {
		t.Fatalf("garbage must be refused, exit %d", code)
	}
	if code := engagementKey([]string{"import", "--force"}, strings.NewReader(backup+"\n"), &out, &errb); code != 0 {
		t.Fatalf("forced import: exit %d: %s", code, errb.String())
	}

	if err := os.Remove(filepath.Join(root, filepath.FromSlash(sift.LedgerRel))); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runEngagement(t, "verify"); code != 1 || !strings.Contains(out, "truncated or rewritten") {
		t.Fatalf("a deleted ledger must fail the witness: exit %d: %s", code, out)
	}
	if code, _, e := runEngagement(t, "key", "forget"); code != 0 {
		t.Fatalf("forget: exit %d: %s", code, e)
	}
	if code, out, _ := runEngagement(t, "verify"); code != 0 || !strings.Contains(out, "0 entries") {
		t.Fatalf("after forget: exit %d: %s", code, out)
	}
	if code, _, _ := runEngagement(t, "key", "bogus"); code != 2 {
		t.Errorf("an unknown key subcommand must be a usage error, got %d", code)
	}
}
