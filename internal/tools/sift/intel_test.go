package sift

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

const kevFixture = `{"title":"CISA KEV","catalogVersion":"2026.12.11","count":2,"vulnerabilities":[
 {"cveID":"CVE-2021-44228","knownRansomwareCampaignUse":"Known"},
 {"cveID":"CVE-2023-1111","knownRansomwareCampaignUse":"Unknown"}]}`

func intelDir(t *testing.T) string {
	t.Helper()
	dir := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(dir, IntelKEVFile), []byte(kevFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("#model_version:v2026.06.15,score_date:2026-12-12T12:00:23Z\ncve,epss,percentile\nCVE-2021-44228,0.97500,0.99990\nCVE-2024-0002,0.00100,0.10000\n"))
	zw.Close()
	if err := os.WriteFile(filepath.Join(dir, IntelEPSSFile), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestProbeIntelReadsBothFeedHeaders(t *testing.T) {
	st := ProbeIntel(intelDir(t))
	if st.KEVVersion != "2026.12.11" || st.KEVCount != 2 || st.EPSSDate != "2026-12-12" {
		t.Fatalf("status = %+v", st)
	}
	if empty := ProbeIntel(testenv.TempDir(t)); empty.Cached() {
		t.Fatalf("an empty directory reads as cached: %+v", empty)
	}
}

func TestMalformedFeedsCarryTheirIdentity(t *testing.T) {
	if _, _, err := ParseKEV([]byte(`{"catalogVersion":"x","vulnerabilities":[]}`)); !errors.Is(err, ErrIntelFeed) {
		t.Fatalf("empty KEV: %v", err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("cve,score\n"))
	zw.Close()
	zr, _ := gzip.NewReader(&buf)
	if _, err := EPSSScoreDate(bufioReader(zr)); !errors.Is(err, ErrIntelFeed) {
		t.Fatalf("bad EPSS header: %v", err)
	}
}

const trivyIntelFixture = `{"Results":[{"Target":"go.sum","Vulnerabilities":[
 {"VulnerabilityID":"CVE-2024-0002","PkgName":"a","InstalledVersion":"1","FixedVersion":"2","Severity":"CRITICAL","Title":"crit"},
 {"VulnerabilityID":"CVE-2021-44228","PkgName":"log4j","InstalledVersion":"2.14","FixedVersion":"2.17","Severity":"HIGH","Title":"log4shell"}]}]}`

func TestTrivyListsKnownExploitedFirstWithScores(t *testing.T) {
	root := workspace(t, "go.sum")
	fakeScanner(t, "trivy", trivyIntelFixture, 0)
	out, err := newTrivyScanTool(scannerHost{root: root}, IntelEndpoint{Dir: intelDir(t)}, TrivyEndpoint{}).Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	log4j, crit := strings.Index(out, "CVE-2021-44228"), strings.Index(out, "CVE-2024-0002")
	if log4j < 0 || crit < 0 || log4j > crit {
		t.Fatalf("the known-exploited HIGH must list before the unexploited CRITICAL:\n%s", out)
	}
	for _, want := range []string{"[KEV, ransomware; EPSS 0.97 p100]", "[EPSS 0.00 p10]", "intel: CISA KEV 2026.12.11, EPSS 2026-12-12; 1 findings are known exploited"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	plain, err := newTrivyScanTool(scannerHost{root: root}, IntelEndpoint{}, TrivyEndpoint{}).Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil || !strings.Contains(plain, "sift-code intel update") || strings.Contains(plain, "KEV,") {
		t.Fatalf("without a cache the tool must say how to fill it and mark nothing:\n%s", plain)
	}
}
