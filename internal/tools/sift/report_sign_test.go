package sift

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

func signingSetup(t *testing.T) (dir, root, report string) {
	t.Helper()
	l, root := testLedger(t)
	dir = useKeyDir(t, root)
	appendN(t, l, "a", "b")
	report = filepath.Join(root, "report.pdf")
	if err := os.WriteFile(report, []byte("%PDF-1.7 the report"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, root, report
}

func TestSignedReportVerifiesAgainstTheKeyTheReaderTrusts(t *testing.T) {
	dir, root, report := signingSetup(t)
	_, before, _ := ReadLedger(root)
	sigPath, err := SignReport(dir, root, report, "J. Tan", time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC))
	if err != nil || sigPath != report+ReportSigSuffix {
		t.Fatalf("SignReport = %q, %v", sigPath, err)
	}
	pub, err := ReportSigningPublicKey(dir)
	if err != nil || len(pub) != 64 {
		t.Fatalf("public key = %q, %v", pub, err)
	}
	res, err := VerifyReport(report, map[string]string{"the reader's copy": pub})
	if err != nil || !res.OK() || res.SignedBy != "J. Tan" || res.LedgerHead != before.Head || res.TrustedSource != "the reader's copy" {
		t.Fatalf("res=%+v err=%v, want a valid signature by a trusted key over the ledger head %s", res, err, before.Head)
	}
	if info, _ := os.Stat(filepath.Join(dir, reportSigningKeyFile)); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("signing key mode = %v, want 0600", info.Mode().Perm())
	}
	entries, check, _ := ReadLedger(root)
	if last := entries[len(entries)-1]; !check.Intact() || last.Kind != LedgerNote || !strings.Contains(last.Detail, "report.pdf signed by key") {
		t.Errorf("signing must leave a note on the ledger, got %+v", last)
	}
}

func TestSignedReportCatchesAChangedFileAndAForgedSignature(t *testing.T) {
	dir, root, report := signingSetup(t)
	if _, err := SignReport(dir, root, report, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	pub, _ := ReportSigningPublicKey(dir)
	trust := map[string]string{"k": pub}

	if err := os.WriteFile(report, []byte("%PDF-1.7 an edited report"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyReport(report, trust); err != nil || res.FileMatches || !res.SignatureOK || res.OK() {
		t.Fatalf("an edited report: res=%+v err=%v, want a valid signature over a different file", res, err)
	}

	sum, size, _ := hashFile(report)
	raw, _ := os.ReadFile(report + ReportSigSuffix)
	var sf reportSigFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		t.Fatal(err)
	}
	sf.Payload.SHA256, sf.Payload.Size = sum, size
	forged, _ := json.Marshal(sf)
	if err := os.WriteFile(report+ReportSigSuffix, forged, 0o644); err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyReport(report, trust); err != nil || res.SignatureOK || res.OK() {
		t.Fatalf("a rewritten payload: res=%+v err=%v, want the signature to fail", res, err)
	}
}

func TestSignatureFromAnUnknownKeyIsNotTrusted(t *testing.T) {
	dir, root, report := signingSetup(t)
	if _, err := SignReport(dir, root, report, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err := VerifyReport(report, nil)
	if err != nil || !res.SignatureOK || !res.FileMatches || res.KeyTrusted || res.OK() {
		t.Fatalf("res=%+v err=%v, want a valid signature that nobody vouches for", res, err)
	}
	other := "00" + strings.Repeat("11", 31)
	if res, _ := VerifyReport(report, map[string]string{"x": other}); res.KeyTrusted {
		t.Error("a different key must not be trusted")
	}
}

func TestReportIsNotSignedOverABrokenLedger(t *testing.T) {
	dir, root, report := signingSetup(t)
	l := newLedger(root)
	rewriteLedger(t, l, func(e []LedgerEntry) []LedgerEntry { e[0].Tool = "forged"; return e })
	if _, err := SignReport(dir, root, report, "", time.Now()); !errors.Is(err, ErrReportLedgerBroken) {
		t.Fatalf("err = %v, want ErrReportLedgerBroken", err)
	}
	if _, err := os.Stat(report + ReportSigSuffix); err == nil {
		t.Error("no signature may be written over a broken ledger")
	}
}

func TestSigningRefusesWhatItCannotSign(t *testing.T) {
	dir, root, report := signingSetup(t)
	if _, err := VerifyReport(report, nil); !errors.Is(err, ErrReportNotSigned) {
		t.Errorf("an unsigned report: %v, want ErrReportNotSigned", err)
	}
	if _, err := SignReport(dir, root, report+ReportSigSuffix, "", time.Now()); err == nil {
		t.Error("a signature file must not be signed")
	}
	if _, err := SignReport(dir, root, filepath.Join(root, "missing.pdf"), "", time.Now()); err == nil {
		t.Error("a missing file must not be signed")
	}
	if _, err := SignReport(dir, root, root, "", time.Now()); err == nil {
		t.Error("a directory must not be signed")
	}
	if _, err := SignReport("", root, report, "", time.Now()); !errors.Is(err, ErrLedgerKeyOff) {
		t.Errorf("signing with no key directory: %v", err)
	}
	if err := os.WriteFile(report+ReportSigSuffix, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReport(report, nil); err == nil {
		t.Error("a damaged signature file must be refused")
	}
}

func TestReportSigningKeyBackupAndRestore(t *testing.T) {
	dir, root, report := signingSetup(t)
	if _, err := ExportReportSigningKey(dir); !errors.Is(err, ErrReportKeyNotFound) {
		t.Fatalf("export before a key exists: %v", err)
	}
	if _, err := SignReport(dir, root, report, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	seed, err := ExportReportSigningKey(dir)
	if err != nil || len(seed) != 64 {
		t.Fatalf("export = %q, %v", seed, err)
	}
	pub, _ := ReportSigningPublicKey(dir)
	if err := ImportReportSigningKey(dir, seed, false); !errors.Is(err, ErrLedgerKeyExists) {
		t.Errorf("import over a key: %v", err)
	}
	if err := ImportReportSigningKey(dir, "nope", true); !errors.Is(err, ErrLedgerKeyInvalid) {
		t.Errorf("import of garbage: %v", err)
	}
	restored := filepath.Join(testenv.TempDir(t), "restored")
	if err := ImportReportSigningKey(restored, seed, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := ReportSigningPublicKey(restored); got != pub {
		t.Errorf("a restored key must give the same public key: %q vs %q", got, pub)
	}
}
