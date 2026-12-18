package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

type updateServer struct {
	srv   *httptest.Server
	hits  atomic.Int32
	etag  string
	tag   string
	delay time.Duration
}

func newUpdateServer(t *testing.T, tag string) *updateServer {
	t.Helper()
	u := &updateServer{etag: `"e1"`, tag: tag}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		time.Sleep(u.delay)
		if r.Header.Get("If-None-Match") == u.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", u.etag)
		_ = json.NewEncoder(w).Encode(completeCLIRelease(u.tag, false))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *updateServer) updater(t *testing.T, version string, enabled bool) startupUpdater {
	return startupUpdater{
		enabled: enabled, version: version, url: u.srv.URL,
		path: filepath.Join(testenv.TempDir(t), "update-state.json"), client: u.srv.Client(),
	}
}

func TestStartupUpdateDisabledNeverTouchesTheNetwork(t *testing.T) {
	u := newUpdateServer(t, "v1.0.3")
	if offer := u.updater(t, "v1.0.2", false).check(context.Background()); offer != nil {
		t.Fatal("a disabled check returned an offer")
	}
	if u.hits.Load() != 0 {
		t.Fatalf("a disabled check made %d requests", u.hits.Load())
	}
}

func TestStartupUpdateOffersOnlyNewerReleases(t *testing.T) {
	cases := []struct {
		have, latest string
		want         bool
	}{
		{"v1.0.2", "v1.0.3", true},
		{"v1.0.3", "v1.0.3", false},
		{"v1.0.4", "v1.0.3", false},
		{"v1.1.1-3-ge8e2c6f0e", "v1.1.1", false},
		{"v1.1.1-3-ge8e2c6f0e", "v1.1.2", true},
		{"v1.2.0-rc.1", "v1.1.1", false},
		{"dev", "v1.0.3", false},
	}
	for _, c := range cases {
		u := newUpdateServer(t, c.latest)
		got := u.updater(t, c.have, true).check(context.Background()) != nil
		if got != c.want {
			t.Errorf("have %s latest %s: offer = %v, want %v", c.have, c.latest, got, c.want)
		}
	}
}

func TestStartupUpdateDeclineIsRememberedUntilANewerRelease(t *testing.T) {
	u := newUpdateServer(t, "v1.0.3")
	up := u.updater(t, "v1.0.2", true)
	offer := up.check(context.Background())
	if offer == nil {
		t.Fatal("expected an offer")
	}
	var out strings.Builder
	installed := false
	res := offer.prompt(strings.NewReader("n\n"), &out, func(*http.Client, *ghRelease, string, string) int { installed = true; return 0 })
	if res != startupUpdateDeclined || installed {
		t.Fatalf("decline result %v installed %v", res, installed)
	}
	if again := up.check(context.Background()); again != nil {
		t.Fatal("a declined release was offered again")
	}
	u.tag, u.etag = "v1.0.4", `"e2"`
	if next := up.check(context.Background()); next == nil || next.latest != "v1.0.4" {
		t.Fatalf("a newer release was not offered: %+v", next)
	}
}

func TestStartupUpdateYesInstallsAndEmptyInputDeclines(t *testing.T) {
	u := newUpdateServer(t, "v1.0.3")
	offer := u.updater(t, "v1.0.2", true).check(context.Background())
	calls := 0
	install := func(_ *http.Client, _ *ghRelease, cur, latest string) int {
		calls++
		if cur != "v1.0.2" || latest != "v1.0.3" {
			t.Errorf("install got %s -> %s", cur, latest)
		}
		return 0
	}
	if res := offer.prompt(strings.NewReader("yes\n"), &strings.Builder{}, install); res != startupUpdateInstalled || calls != 1 {
		t.Fatalf("yes: result %v calls %d", res, calls)
	}
	offer2 := u.updater(t, "v1.0.2", true).check(context.Background())
	if res := offer2.prompt(strings.NewReader(""), &strings.Builder{}, install); res != startupUpdateDeclined || calls != 1 {
		t.Fatalf("empty input: result %v calls %d", res, calls)
	}
	failing := func(*http.Client, *ghRelease, string, string) int { return 1 }
	offer3 := u.updater(t, "v1.0.2", true).check(context.Background())
	if res := offer3.prompt(strings.NewReader("y\n"), &strings.Builder{}, failing); res != startupUpdateFailed {
		t.Fatalf("failed install result %v", res)
	}
}

func TestStartupUpdateUsesETagForUnchangedReleases(t *testing.T) {
	u := newUpdateServer(t, "v1.0.3")
	up := u.updater(t, "v1.0.2", true)
	if up.check(context.Background()) == nil {
		t.Fatal("first check found nothing")
	}
	if up.check(context.Background()) == nil {
		t.Fatal("cached check lost the offer")
	}
	if u.hits.Load() != 2 {
		t.Fatalf("hits = %d", u.hits.Load())
	}
	st := loadStartupUpdateState(up.path)
	if st.ETag != `"e1"` || st.Release == nil {
		t.Fatalf("state not cached: %+v", st)
	}
}

func TestStartupUpdateGivesUpWithinItsBudget(t *testing.T) {
	u := newUpdateServer(t, "v1.0.3")
	u.delay = 3 * time.Second
	start := time.Now()
	if u.updater(t, "v1.0.2", true).check(context.Background()) != nil {
		t.Fatal("a slow server produced an offer")
	}
	if d := time.Since(start); d > startupUpdateBudget+500*time.Millisecond {
		t.Fatalf("check took %s", d)
	}
}

func TestStartupUpdateIgnoresErrorsAndBadReleases(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","assets":[]}`))
	}))
	defer bad.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer down.Close()
	for _, srv := range []*httptest.Server{bad, down} {
		up := startupUpdater{enabled: true, version: "v1.0.2", url: srv.URL, path: filepath.Join(testenv.TempDir(t), "s.json"), client: srv.Client()}
		if up.check(context.Background()) != nil {
			t.Fatalf("unusable release from %s produced an offer", srv.URL)
		}
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	url := gone.URL
	gone.Close()
	up := startupUpdater{enabled: true, version: "v1.0.2", url: url, path: filepath.Join(testenv.TempDir(t), "s.json"), client: http.DefaultClient}
	if up.check(context.Background()) != nil {
		t.Fatal("an unreachable server produced an offer")
	}
}

func TestStartupUpdateSkipsManagedInstalls(t *testing.T) {
	u := newUpdateServer(t, "v1.0.3")
	up := u.updater(t, "v1.0.2", true)
	up.managed = func() error { return &managedInstallError{manager: "npm"} }
	if up.check(context.Background()) != nil || u.hits.Load() != 0 {
		t.Fatal("a managed install was checked")
	}
}

func TestStartStartupUpdateCheckIsOffByDefault(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	if offer := <-startStartupUpdateCheck("v1.0.2"); offer != nil {
		t.Fatal("default config produced an offer")
	}
}

func TestOfferStartupUpdateReturnsFalseWithoutInstall(t *testing.T) {
	ch := make(chan *startupUpdateOffer, 1)
	ch <- nil
	if offerStartupUpdate(ch, strings.NewReader(""), &strings.Builder{}) {
		t.Fatal("expected nil offer to return false")
	}

	u := newUpdateServer(t, "v1.0.3")
	offer := u.updater(t, "v1.0.2", true).check(context.Background())
	ch2 := make(chan *startupUpdateOffer, 1)
	ch2 <- offer
	if offerStartupUpdate(ch2, strings.NewReader("n\n"), &strings.Builder{}) {
		t.Fatal("expected declined offer to return false")
	}
}

func TestReexecBinaryPathStripsDeletedSuffix(t *testing.T) {
	bin := filepath.Join(testenv.TempDir(t), "sift-code")
	if err := os.WriteFile(bin, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	useExecutable(t, bin+" (deleted)")
	got, err := reexecBinaryPath()
	if err != nil {
		t.Fatalf("reexecBinaryPath: %v", err)
	}
	want, err := resolveSymlinks(bin)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
