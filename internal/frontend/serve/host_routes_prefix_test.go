package serve

import (
	"net/http"
	"testing"
)

// A route behind a pane's prefix is the same route: a paired device must not
// reach a host-only one by naming the pane it lives in.
func TestHostOnlyRouteSeesThroughThePanePrefix(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{http.MethodPost, runtimePrefix + "pane-1/terminals/7/input", true},
		{http.MethodHead, runtimePrefix + "pane-1/terminals/7/stream", true},
		{http.MethodPost, "/terminals/7/input", true},
		{http.MethodGet, runtimePrefix + "pane-1/status", false},
		{http.MethodGet, runtimePrefix + "pane-1", false},
	} {
		if got := hostOnlyRoute(tc.method, tc.path); got != tc.want {
			t.Errorf("hostOnlyRoute(%s, %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}
