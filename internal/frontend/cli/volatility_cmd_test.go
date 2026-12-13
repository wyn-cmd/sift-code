package cli

import (
	"bytes"
	"strings"
	"testing"

	"reasonix/internal/tools/sift"
)

func TestVolatilityStatusHintsPullWhenImageMissing(t *testing.T) {
	got := renderVolatilityStatus(sift.VolatilityStatus{
		Runtime:      "podman",
		Image:        sift.VolatilityDefaultImage,
		ImagePresent: false,
		Memory:       "4g",
		CPUs:         "2",
	})
	for _, want := range []string{"present=false", "runtime podman", "4g RAM / 2 CPUs", "sift-code volatility pull"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
}

func TestVolatilityCommandRejectsUnknownVerbs(t *testing.T) {
	var out, errb bytes.Buffer
	if code := volatilityCommand([]string{"run-anything"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "usage") {
		t.Fatalf("code=%d stderr=%q", code, errb.String())
	}
}
