package cli

import (
	"bytes"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/tools/sift"
)

func TestDiskStatusHintsPullWhenAnImageIsMissing(t *testing.T) {
	got := renderDiskStatus(sift.DiskStatus{
		Runtime: "podman", Memory: "4g", CPUs: "2",
		TSKImage: sift.DiskDefaultTSKImage, TSKPresent: true,
		PlasoImage: sift.DiskDefaultPlasoImage, PlasoPresent: false,
	})
	for _, want := range []string{"runtime podman", "4g RAM / 2 CPUs", "sleuthkit: image " + sift.DiskDefaultTSKImage + " (present=true)", "plaso:     image " + sift.DiskDefaultPlasoImage + " (present=false)", "sift-code disk pull"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	ready := renderDiskStatus(sift.DiskStatus{Runtime: "podman", TSKPresent: true, PlasoPresent: true})
	if strings.Contains(ready, "next:") {
		t.Errorf("a ready setup should not suggest a pull: %q", ready)
	}
	if got := renderDiskStatus(sift.DiskStatus{Err: sift.ErrDiskNoRuntime}); !strings.Contains(got, "runtime none found") || !strings.Contains(got, "problem:") || strings.Contains(got, "next:") {
		t.Errorf("no runtime = %q", got)
	}
}

func TestDiskCommandRejectsUnknownVerbsAndComponents(t *testing.T) {
	var out, errb bytes.Buffer
	if code := diskCommand([]string{"run-anything"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "usage: sift-code disk") {
		t.Fatalf("code=%d stderr=%q", code, errb.String())
	}
	errb.Reset()
	if code := diskCommand(nil, &out, &errb); code != 2 {
		t.Fatalf("no verb: code=%d", code)
	}
	t.Setenv("PATH", testenv.TempDir(t))
	errb.Reset()
	if code := diskCommand([]string{"pull", "bogus", "--root", testenv.TempDir(t)}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "disk pull:") {
		t.Errorf("pull with no runtime: code=%d stderr=%q", code, errb.String())
	}
}
