package cli

import (
	"bytes"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

func runEngagement(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := engagementCommand(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestEngagementSelfOwnedAndSharedScopeAreUserEditable(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Chdir(testenv.TempDir(t))
	if code, _, e := runEngagement(t, "set", "self_owned", "maybe"); code != 2 || !strings.Contains(e, "true or false") {
		t.Fatalf("a bad self_owned value: exit %d: %s", code, e)
	}
	if code, _, e := runEngagement(t, "set", "self_owned", "true"); code != 0 {
		t.Fatalf("exit %d: %s", code, e)
	}
	if code, _, e := runEngagement(t, "scope", "add", "10.20.0.0/24", "*.lab.example.com"); code != 0 {
		t.Fatalf("scope add exit %d: %s", code, e)
	}
	e := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement
	if !e.SelfOwned || len(e.Scope) != 2 {
		t.Fatalf("saved %+v", e)
	}
	_, status, _ := runEngagement(t, "status")
	for _, want := range []string{"self_owned:", "authorisation: self-owned", "shared 2 entries"} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
	if code, _, _ := runEngagement(t, "scope", "remove", "10.20.0.0/24"); code != 0 || len(config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.Scope) != 1 {
		t.Fatal("scope remove did not remove the entry")
	}
	if code, _, _ := runEngagement(t, "scope", "add", "0.0.0.0/0"); code == 0 {
		t.Fatal("a scope entry covering every address was accepted")
	}
	runEngagement(t, "set", "self_owned", "false")
	if _, status, _ := runEngagement(t, "status"); !strings.Contains(status, "authorisation: MISSING") {
		t.Errorf("status must say scans are refused when nothing is recorded:\n%s", status)
	}
}

func TestEngagementSetClearAndStatus(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Chdir(testenv.TempDir(t))
	if code, _, e := runEngagement(t, "set", "client", "Acme", "Pte", "Ltd"); code != 0 {
		t.Fatalf("set exit %d: %s", code, e)
	}
	runEngagement(t, "set", "window_start", "2026-12-14")
	runEngagement(t, "set", "window_end", "2026-12-18")
	e := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement
	if e.Client != "Acme Pte Ltd" || e.WindowStart != "2026-12-14" || e.WindowEnd != "2026-12-18" {
		t.Fatalf("saved %+v", e)
	}
	_, status, _ := runEngagement(t, "status")
	for _, want := range []string{"client:", "Acme Pte Ltd", "window_end:", "ledger: 0 entries"} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
	if code, _, _ := runEngagement(t, "clear", "client"); code != 0 || config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.Client != "" {
		t.Fatal("clear did not empty the key")
	}
}

func TestEngagementTargetCapIsSetClearedValidatedAndShown(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Chdir(testenv.TempDir(t))
	_, status, _ := runEngagement(t, "status")
	if !strings.Contains(status, "concurrency: at most 2 active scans against one target at once (the default;") {
		t.Fatalf("status does not show the default limit:\n%s", status)
	}
	if code, out, e := runEngagement(t, "set", "max_per_target", "4"); code != 0 || !strings.Contains(out, "at most 4 active scans") {
		t.Fatalf("set: exit %d: %s %s", code, out, e)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.MaxPerTarget; got != 4 {
		t.Fatalf("saved %d", got)
	}
	_, status, _ = runEngagement(t, "status")
	if !strings.Contains(status, "concurrency: at most 4 active scans") || strings.Contains(status, "the default;") {
		t.Fatalf("status after setting 4:\n%s", status)
	}
	for _, bad := range []string{"0", "17", "-1", "many", "2.5"} {
		if code, _, e := runEngagement(t, "set", "max_per_target", bad); code != 2 || !strings.Contains(e, "from 1 to 16") {
			t.Errorf("%q: exit %d: %s", bad, code, e)
		}
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.MaxPerTarget; got != 4 {
		t.Fatalf("a rejected value changed the setting to %d", got)
	}
	if code, out, e := runEngagement(t, "clear", "max_per_target"); code != 0 || !strings.Contains(out, "at most 2 active scans") {
		t.Fatalf("clear: exit %d: %s %s", code, out, e)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.MaxPerTarget; got != 0 {
		t.Fatalf("clear left %d", got)
	}
}

func TestEngagementReportTemplate(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Chdir(testenv.TempDir(t))
	if code, _, e := runEngagement(t, "set", "report_template", "Midnight"); code != 0 {
		t.Fatalf("set exit %d: %s", code, e)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.ReportTemplate; got != "midnight" {
		t.Fatalf("saved %q, want midnight", got)
	}
	if code, _, _ := runEngagement(t, "set", "report_template", "neon"); code == 0 {
		t.Error("an unknown template was accepted")
	}
	_, list, _ := runEngagement(t, "templates")
	for _, want := range []string{"classic", "modern", "midnight", "mono"} {
		if !strings.Contains(list, want) {
			t.Errorf("templates lacks %q:\n%s", want, list)
		}
	}
}

func TestEngagementRefusesWindowsItCannotRead(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Chdir(testenv.TempDir(t))
	for _, args := range [][]string{{"set", "window_start", "next tuesday"}, {"set", "window_end", "2026-13-40"}, {"set", "nope", "x"}, {"set", "client"}, {"bogus"}, {}} {
		if code, _, _ := runEngagement(t, args...); code == 0 {
			t.Errorf("%v was accepted", args)
		}
	}
	runEngagement(t, "set", "window_start", "2026-12-20")
	if code, _, e := runEngagement(t, "set", "window_end", "2026-12-10"); code == 0 || !strings.Contains(e, "before") {
		t.Errorf("a window that ends before it starts was saved (exit %d, %q)", code, e)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.WindowEnd; got != "" {
		t.Errorf("window_end = %q after a refused set", got)
	}
}

func TestEngagementStatusReportsAClosedWindow(t *testing.T) {
	s := config.SiftConfig{Engagement: config.EngagementConfig{WindowEnd: "2026-12-01"}}
	got := renderEngagementStatus(s, testenv.TempDir(t), time.Date(2026, 12, 15, 9, 0, 0, 0, time.Local))
	if !strings.Contains(got, "window: CLOSED, active scans are refused") {
		t.Fatalf("status = %q", got)
	}
}

func TestEngagementVerifyChecksAReportsChainHead(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	root := testenv.TempDir(t)
	t.Chdir(root)
	if code, out, _ := runEngagement(t, "verify"); code != 0 || !strings.Contains(out, "0 entries, chain intact") {
		t.Fatalf("empty ledger: exit %d, %q", code, out)
	}
	for _, text := range []string{"first", "second"} {
		if code, _, e := runEngagement(t, "note", text); code != 0 {
			t.Fatalf("note exit %d: %s", code, e)
		}
	}
	ledgerPath := filepath.Join(root, filepath.FromSlash(sift.LedgerRel))
	entries, _, _ := sift.ReadLedger(root)
	first := entries[0]
	raw, _ := os.ReadFile(ledgerPath)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if code, out, _ := runEngagement(t, "verify", first.Hash); code != 0 || !strings.Contains(out, "is entry 1 of 2") {
		t.Fatalf("an earlier head: exit %d, %q", code, out)
	}
	if code, out, _ := runEngagement(t, "verify", strings.Repeat("0", 64)); code != 1 || !strings.Contains(out, "is not in this ledger") {
		t.Fatalf("a foreign head: exit %d, %q", code, out)
	}
	if err := os.WriteFile(ledgerPath, []byte(strings.Replace(strings.Join(lines, "\n"), `"detail":"first"`, `"detail":"edited"`, 1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runEngagement(t, "verify"); code != 1 || !strings.Contains(out, "BROKEN at entry 1") {
		t.Fatalf("an edited ledger: exit %d, %q", code, out)
	}
}

func TestEngagementNoteIsRecordedCappedAndRefusedWhenEmpty(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	root := testenv.TempDir(t)
	t.Chdir(root)
	if code, _, _ := runEngagement(t, "note"); code == 0 {
		t.Fatal("a note with no text was accepted")
	}
	if code, _, _ := runEngagement(t, "note", "   "); code == 0 {
		t.Fatal("a blank note was accepted")
	}
	runEngagement(t, "note", "Client agreed by phone to add", "10.9.0.0/24", strings.Repeat("x", 900))
	entries, check, _ := sift.ReadLedger(root)
	if len(entries) != 1 || !check.Intact() || entries[0].Kind != sift.LedgerNote || entries[0].Tool != "tester" || len(entries[0].Detail) > 505 || !strings.HasPrefix(entries[0].Detail, "Client agreed by phone to add 10.9.0.0/24") {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEngagementReportBrandSettings(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	dir := testenv.TempDir(t)
	img := image.NewNRGBA(image.Rect(0, 0, 64, 32))
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "logo.png"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, kv := range [][2]string{{"report_colour", "#0f766e"}, {"report_font", "Noto Sans"}, {"report_sections", "findings, summary"}, {"report_logo", "logo.png"}} {
		if code, _, e := runEngagement(t, "set", kv[0], kv[1]); code != 0 {
			t.Fatalf("set %s exit %d: %s", kv[0], code, e)
		}
	}
	e := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement
	if e.ReportColour != "#0f766e" || e.ReportFont != "Noto Sans" || e.ReportSections != "findings, summary" || e.ReportLogo != filepath.Join(dir, "logo.png") {
		t.Fatalf("saved %+v, want the logo stored as an absolute path", e)
	}
	_, status, _ := runEngagement(t, "status")
	for _, want := range []string{"report_colour:", "report_font:", "report_logo:", "report_sections:"} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
	for _, bad := range [][2]string{{"report_colour", "teal"}, {"report_font", "x;y"}, {"report_sections", "summary,nope"}, {"report_logo", "missing.png"}} {
		if code, _, _ := runEngagement(t, "set", bad[0], bad[1]); code == 0 {
			t.Errorf("%s=%q was accepted", bad[0], bad[1])
		}
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.ReportColour; got != "#0f766e" {
		t.Errorf("a refused set changed report_colour to %q", got)
	}
	if code, _, _ := runEngagement(t, "clear", "report_logo"); code != 0 || config.LoadForEdit(config.UserConfigPath()).Sift.Engagement.ReportLogo != "" {
		t.Error("clear did not empty report_logo")
	}
}
