package cli

import (
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
	"time"

	"reasonix/internal/tools/sift"
)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	return b.Bytes()
}

func TestCheckEPSSAcceptsOnlyThePublishedShape(t *testing.T) {
	if err := checkEPSS(gz(t, "#model_version:v1,score_date:2026-12-12T00:00:00Z\ncve,epss,percentile\nCVE-1999-0001,0.1,0.5\n")); err != nil {
		t.Fatalf("published shape refused: %v", err)
	}
	for _, bad := range [][]byte{[]byte("not gzip"), gz(t, "<html>maintenance</html>\n")} {
		if err := checkEPSS(bad); !errors.Is(err, sift.ErrIntelFeed) {
			t.Fatalf("%q: err = %v, want ErrIntelFeed", bad[:8], err)
		}
	}
}

func TestIntelStatusSaysHowToFillAnEmptyCache(t *testing.T) {
	if got := renderIntelStatus(sift.IntelStatus{}, time.Now()); !strings.Contains(got, "sift-code intel update") {
		t.Fatalf("empty status = %q", got)
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	st := sift.IntelStatus{Dir: "/c", KEVVersion: "2026.12.11", KEVCount: 3, KEVFetched: now.Add(-2 * time.Hour), EPSSDate: "2026-12-12", EPSSFetched: now.Add(-26 * time.Hour)}
	got := renderIntelStatus(st, now)
	for _, want := range []string{"catalogue 2026.12.11, 3 entries, fetched 2h0m0s ago", "scores of 2026-12-12, fetched 26h0m0s ago"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
}

func TestIntelCommandRejectsUnknownVerbs(t *testing.T) {
	var out, errb bytes.Buffer
	if code := intelCommand([]string{"fetch-everything"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "usage") {
		t.Fatalf("code=%d stderr=%q", code, errb.String())
	}
}
