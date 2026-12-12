package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const gitleaksFixture = `[{"RuleID":"aws-access-token","Description":"AWS key","File":"deploy/old.env","StartLine":3,"Commit":"0123456789abcdef0123","Date":"2024-03-01T10:00:00Z","Secret":"REDACTED","Match":"REDACTED"}]`

func TestGitleaksScansHistoryRedactedAndNeverEchoesTheSecret(t *testing.T) {
	root := workspace(t, "README.md")
	argsFile, _ := fakeScanner(t, "gitleaks", gitleaksFixture, 0)
	out, err := newGitleaksScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"max_commits":50}`))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(readLines(t, argsFile), " ")
	for _, want := range []string{"git --report-format json --report-path - --redact --no-banner", "--exit-code 0", "--log-opts --max-count=50", "-- ."} {
		if !strings.Contains(args, want) {
			t.Fatalf("argv %q lacks %q", args, want)
		}
	}
	if !strings.Contains(out, "aws-access-token deploy/old.env:3: AWS key (commit 0123456789ab, 2024-03-01T10:00:00Z)") || strings.Contains(out, "REDACTED") {
		t.Fatalf("render:\n%s", out)
	}
}

func TestGitleaksRefusesHistoryOptionsInDirMode(t *testing.T) {
	root := workspace(t, "a.txt")
	fakeScanner(t, "gitleaks", "[]", 0)
	if _, err := newGitleaksScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"mode":"dir","max_commits":5}`)); err == nil {
		t.Fatal("max_commits in dir mode must be refused")
	}
	if _, err := newGitleaksScanTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"path":"../etc"}`)); err == nil {
		t.Fatal("a path outside the workspace must be refused")
	}
}
