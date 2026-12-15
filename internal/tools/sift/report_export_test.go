package sift

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func exportReport(t *testing.T, root, args string) (string, error) {
	t.Helper()
	tl := newReportExportTool(root)
	tl.now = func() time.Time { return time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC) }
	return tl.Execute(context.Background(), json.RawMessage(args))
}

func TestReportExportWritesSARIFAndMarkdownWithEvidenceHashes(t *testing.T) {
	root := workspace(t, "src/app.py", "capture.pcap")
	sum := sha256.Sum256([]byte("x"))
	want := hex.EncodeToString(sum[:])
	out, err := exportReport(t, root, `{"name":"Staging review","scope":"staging web tier","not_tested":"UDP services","findings":[
	  {"title":"SQL injection in login","severity":"HIGH","confidence":"high","file":"src/app.py","line":42,"cwe":["cwe-89"],"attack":["t1190"],"remediation":"Use parameterised queries.","evidence_files":["capture.pcap"]},
	  {"title":"Server banner discloses version","severity":"low","target":"10.20.0.5:443"},
	  {"title":"Default admin page exposed","severity":"critical","target":"10.20.0.5"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{".sift/reports/staging-review-20261215T093000Z.sarif", ".sift/reports/staging-review-20261215T093000Z.md"} {
		if !strings.Contains(out, "wrote "+p) {
			t.Errorf("summary lacks %s:\n%s", p, out)
		}
	}
	if !strings.Contains(out, "3 findings (1 critical, 1 high, 1 low)") {
		t.Errorf("summary = %s", out)
	}
	raw, err := os.ReadFile(filepath.Join(root, ".sift/reports/staging-review-20261215T093000Z.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Level      string         `json:"level"`
				Locations  []any          `json:"locations"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("SARIF is not JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 3 || len(doc.Runs[0].Tool.Driver.Rules) != 3 {
		t.Fatalf("SARIF shape: %s", raw)
	}
	r := doc.Runs[0].Results
	if r[0].Level != "error" || r[0].RuleID != "sift-default-admin-page-exposed" || r[2].Level != "note" {
		t.Errorf("results are not ordered by severity: %+v", r)
	}
	if !strings.Contains(string(raw), `"external/cwe/cwe-89"`) || !strings.Contains(string(raw), `"attack/t1190"`) || !strings.Contains(string(raw), want) {
		t.Errorf("SARIF lacks CWE, ATT&CK tags or the evidence hash:\n%s", raw)
	}
	md, _ := os.ReadFile(filepath.Join(root, ".sift/reports/staging-review-20261215T093000Z.md"))
	for _, w := range []string{"# Staging review", "**Scope:** staging web tier", "## 1. [critical] Default admin page exposed", "- Location: src/app.py:42", "CWE: CWE-89", "ATT&CK: T1190", "sha256 `" + want, "## Not tested"} {
		if !strings.Contains(string(md), w) {
			t.Errorf("Markdown lacks %q:\n%s", w, md)
		}
	}
}

func TestReportExportRefusesBadFindingsBeforeWriting(t *testing.T) {
	root := workspace(t, "ok.txt")
	for _, c := range []string{
		`{"findings":[]}`,
		`{"findings":[{"title":"","severity":"high"}]}`,
		`{"findings":[{"title":"x","severity":"severe"}]}`,
		`{"findings":[{"title":"x","severity":"low","cwe":["79"]}]}`,
		`{"findings":[{"title":"x","severity":"low","attack":["T11"]}]}`,
		`{"findings":[{"title":"x","severity":"low","confidence":"certain"}]}`,
		`{"format":"pdf","findings":[{"title":"x","severity":"low"}]}`,
	} {
		if _, err := exportReport(t, root, c); !errors.Is(err, ErrReportRejected) {
			t.Errorf("%s: err = %v, want ErrReportRejected", c, err)
		}
	}
	for _, c := range []string{
		`{"findings":[{"title":"x","severity":"low","file":"../../etc/passwd"}]}`,
		`{"findings":[{"title":"x","severity":"low","evidence_files":["/etc/shadow"]}]}`,
		`{"findings":[{"title":"x","severity":"low","evidence_files":["missing.bin"]}]}`,
	} {
		if _, err := exportReport(t, root, c); err == nil {
			t.Errorf("%s must be refused", c)
		}
	}
	if _, err := os.Stat(filepath.Join(root, ".sift")); err == nil {
		t.Error("a refused request still wrote under .sift")
	}
}

func TestReportMarkdownKeepsModelTextOnOneLine(t *testing.T) {
	root := workspace(t)
	if _, err := exportReport(t, root, `{"format":"markdown","findings":[{"title":"A\n# Injected heading","severity":"low"}]}`); err != nil {
		t.Fatal(err)
	}
	md, _ := os.ReadFile(filepath.Join(root, ".sift/reports/findings-20261215T093000Z.md"))
	if strings.Contains(string(md), "\n# Injected heading") || !strings.Contains(string(md), "A # Injected heading") {
		t.Errorf("title escaped its line:\n%s", md)
	}
}
