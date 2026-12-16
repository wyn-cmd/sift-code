package boot

import (
	"os"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
)

// The limit the user writes in [sift.engagement] reaches the settings every scanner reads, & an
// unset or out-of-range value is held to the default or the ceiling.
func TestEngagementSettingsCarryTheUsersTargetCap(t *testing.T) {
	for _, tc := range []struct {
		toml string
		want int
	}{
		{"[sift.engagement]\nmax_per_target = 5\n", 5},
		{"[sift.engagement]\nmax_per_target = 99\n", 16},
		{"[sift.engagement]\nself_owned = true\n", 2},
	} {
		path := filepath.Join(testenv.TempDir(t), "config.toml")
		if err := os.WriteFile(path, []byte(tc.toml), 0o600); err != nil {
			t.Fatal(err)
		}
		got := EngagementSettingsFrom(config.LoadForEdit(path).Sift.Engagement).TargetCap()
		if got != tc.want {
			t.Errorf("%q gave a cap of %d, want %d", tc.toml, got, tc.want)
		}
	}
}
