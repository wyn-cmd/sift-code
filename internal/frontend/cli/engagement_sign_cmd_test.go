package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
)

func TestEngagementSignAndVerifyReport(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	root := testenv.TempDir(t)
	t.Chdir(root)
	if code, _, e := runEngagement(t, "note", "kick-off"); code != 0 {
		t.Fatalf("note exit %d: %s", code, e)
	}
	report := filepath.Join(root, "report.pdf")
	if err := os.WriteFile(report, []byte("%PDF-1.7 a report"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runEngagement(t, "verify-report", report); code != 1 {
		t.Fatalf("an unsigned report: exit %d: %s", code, out)
	}
	code, out, e := runEngagement(t, "sign", report)
	if code != 0 || !strings.Contains(out, "public key: ") || !strings.Contains(out, report+".sift-sig.json") {
		t.Fatalf("sign: exit %d: %s %s", code, out, e)
	}
	pub := strings.TrimSpace(strings.SplitN(strings.SplitN(out, "public key: ", 2)[1], "\n", 2)[0])
	if code, out, _ := runEngagement(t, "verify-report", report); code != 0 || !strings.Contains(out, "trusted (this machine's signing key)") || !strings.Contains(out, "matches the file that was signed") {
		t.Fatalf("verify: exit %d: %s", code, out)
	}

	if err := os.Remove(filepath.Join(config.EngagementDir(), "report-signing.key")); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runEngagement(t, "verify-report", report); code != 1 || !strings.Contains(out, "NOT TRUSTED") {
		t.Fatalf("without a trusted key: exit %d: %s", code, out)
	}
	if code, out, _ := runEngagement(t, "verify-report", report, "--pubkey", pub); code != 0 || !strings.Contains(out, "trusted (a key you supplied)") {
		t.Fatalf("with the public key: exit %d: %s", code, out)
	}
	if code, _, e := runEngagement(t, "verify-report", report, "--pubkey", "short"); code != 2 {
		t.Fatalf("a bad --pubkey: exit %d: %s", code, e)
	}

	if err := os.WriteFile(report, []byte("%PDF-1.7 an edited report"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runEngagement(t, "verify-report", report, "--pubkey", pub); code != 1 || !strings.Contains(out, "DOES NOT MATCH") {
		t.Fatalf("an edited report: exit %d: %s", code, out)
	}
}

func TestEngagementSigningKeyExportImportAndPublic(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Chdir(testenv.TempDir(t))
	var out, errb bytes.Buffer
	if code := engagementKey([]string{"export", "--signing"}, nil, &out, &errb); code != 1 {
		t.Fatalf("export before a key exists: exit %d", code)
	}
	if code := engagementKey([]string{"public"}, nil, &out, &errb); code != 0 || len(strings.TrimSpace(out.String())) != 64 {
		t.Fatalf("public: exit %d: %q", code, out.String())
	}
	pub := strings.TrimSpace(out.String())
	out.Reset()
	if code := engagementKey([]string{"export", "--signing"}, nil, &out, &errb); code != 0 || len(strings.TrimSpace(out.String())) != 64 {
		t.Fatalf("export: exit %d: %q", code, out.String())
	}
	seed := strings.TrimSpace(out.String())
	out.Reset()
	if code := engagementKey([]string{"import", "--signing"}, strings.NewReader(seed), &out, &errb); code != 1 {
		t.Fatalf("an import over a key must be refused, exit %d", code)
	}
	if code := engagementKey([]string{"import", "--signing", "--force"}, strings.NewReader(seed), &out, &errb); code != 0 || !strings.Contains(out.String(), "report signing key installed") {
		t.Fatalf("forced import: exit %d: %s %s", code, out.String(), errb.String())
	}
	out.Reset()
	engagementKey([]string{"public"}, nil, &out, &errb)
	if strings.TrimSpace(out.String()) != pub {
		t.Errorf("the restored key must give the same public key")
	}
}
