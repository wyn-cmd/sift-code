package serve

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
)

func zoomHome(t *testing.T, stored string) {
	t.Helper()
	home := testenv.TempDir(t)
	t.Setenv("REASONIX_HOME", filepath.Join(home, "home"))
	t.Setenv("REASONIX_STATE_HOME", filepath.Join(home, "state"))
	if stored == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(config.UserConfigPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "[desktop.appearance]\nzoom = " + stored + "\n"
	if err := os.WriteFile(config.UserConfigPath(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The page draws its slider from the announcement, and the development fixture
// stands in for the kernel's: it has to announce what config declares, and the
// named presets have to sit inside it.
func TestFrontendFixtureAndPresetsFollowTheDeclaredRange(t *testing.T) {
	read := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "desktop", "frontend-next", "src", rel))
		if err != nil {
			t.Skipf("desktop frontend not present: %v", err)
		}
		return string(raw)
	}
	fixture := read("port/mock_look.ts")
	m := regexp.MustCompile(`ZOOM = \{ min: ([0-9.]+), max: ([0-9.]+), step: ([0-9.]+) \}`).FindStringSubmatch(fixture)
	if m == nil {
		t.Fatal("the fixture no longer declares its zoom range where this test reads it")
	}
	got := [3]string{m[1], m[2], m[3]}
	want := [3]string{fmt.Sprint(config.ZoomMin), fmt.Sprint(config.ZoomMax), fmt.Sprint(config.ZoomStep)}
	if got != want {
		t.Fatalf("fixture announces %v, config declares %v", got, want)
	}

	presets := regexp.MustCompile(`\[([0-9.]+), "`).FindAllStringSubmatch(read("ui/zoom.ts"), -1)
	if len(presets) == 0 {
		t.Fatal("no presets found in zoom.ts")
	}
	for _, p := range presets {
		v, _ := strconv.ParseFloat(p[1], 64)
		if v < config.ZoomMin || v > config.ZoomMax {
			t.Errorf("preset %v is outside %v..%v", v, config.ZoomMin, config.ZoomMax)
		}
	}
}
