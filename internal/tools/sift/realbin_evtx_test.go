//go:build realbin

package sift

import (
	"os"
	"testing"

	"reasonix/internal/base/testenv"
)

// SIFT_REALBIN_EVTX names a real .evtx file (a public attack sample works); the
// log is not committed. hayabusa must sit beside its rules folder.
func TestRealHayabusaFindsDetectionsInARealEventLog(t *testing.T) {
	needBin(t, "hayabusa")
	sample := os.Getenv("SIFT_REALBIN_EVTX")
	if sample == "" {
		if strict() {
			t.Fatal("SIFT_REALBIN_EVTX is not set")
		}
		t.Skip("SIFT_REALBIN_EVTX is not set")
	}
	body, err := os.ReadFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	root := testenv.TempDir(t)
	if err := os.MkdirAll(root+"/logs", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/logs/sample.evtx", body, 0o644); err != nil {
		t.Fatal(err)
	}
	tl := newEvtxHuntTool(realHost(t, root), HayabusaEndpoint{})
	out := execTool(t, tl, `{"path":"logs/sample.evtx","min_level":"informational"}`)
	wantAll(t, out, "evtx_hunt:", "detections from")
	wantNone(t, out, "0 detections")
}
