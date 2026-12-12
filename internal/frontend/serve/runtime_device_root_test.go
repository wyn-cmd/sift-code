package serve

import (
	"testing"
)

func TestDeviceMayOpenRootNamesOnlyKnownFolders(t *testing.T) {
	known := []string{"/work/a", "/work/b"}
	for root, want := range map[string]bool{"": true, "/work/a": true, "/work/a/": true, "/work/b/../b": true, "/work": false, "/etc": false, "/work/a/sub": false} {
		if got := deviceMayOpenRoot(root, known); got != want {
			t.Errorf("deviceMayOpenRoot(%q) = %v, want %v", root, got, want)
		}
	}
}
