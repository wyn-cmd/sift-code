package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"reasonix/internal/base/netclient"
	"reasonix/internal/contract/config"
	"reasonix/internal/safety/redirectguard"
)

const (
	startupUpdateBudget      = 1500 * time.Millisecond
	startupUpdateConnect     = 500 * time.Millisecond
	startupUpdateStateName   = "update-state.json"
	ghAPILatestRelease       = "https://api.github.com/repos/" + ghOwner + "/" + ghRepo + "/releases/latest"
	startupUpdateMaxBodySize = 1 << 20
)

// startupUpdateState is what the startup check remembers between runs: the
// release the user declined, and the last answer with its ETag so an unchanged
// release costs one tiny 304 reply.
type startupUpdateState struct {
	Skipped string     `json:"skipped,omitempty"`
	ETag    string     `json:"etag,omitempty"`
	Release *ghRelease `json:"release,omitempty"`
}

func startupUpdateStatePath() string {
	return filepath.Join(config.ReasonixHomeDir(), startupUpdateStateName)
}

// loadStartupUpdateState reads the state file. A missing or damaged file is an
// empty state, never an error, because the check must not get in the way.
func loadStartupUpdateState(path string) startupUpdateState {
	var st startupUpdateState
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	return st
}

func saveStartupUpdateState(path string, st startupUpdateState) {
	raw, err := json.Marshal(st)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}

// startupUpdateOffer is a newer release the user may want, found by the check.
type startupUpdateOffer struct {
	release *ghRelease
	current string
	latest  string
	client  *http.Client
	state   startupUpdateState
	path    string
}

// startupUpdater holds the seams the check needs, so tests can point it at a
// local server and a temporary state file.
type startupUpdater struct {
	enabled bool
	version string
	url     string
	path    string
	client  *http.Client
	// installClient downloads the archive with the same patience as `upgrade`.
	installClient *http.Client
	managed       func() error
}

// fetchLatestCached asks for the newest stable release, sending the stored ETag
// and reusing the stored body when GitHub answers 304.
func (u startupUpdater) fetchLatestCached(ctx context.Context, st *startupUpdateState) (*ghRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "sift-code-cli")
	if token := githubAPIToken(); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if st.ETag != "" && st.Release != nil {
		req.Header.Set("If-None-Match", st.ETag)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		if st.Release == nil {
			return nil, errors.New("304 without a cached release")
		}
		return st.Release, nil
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("GitHub API: %s", resp.Status)
	}
	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, startupUpdateMaxBodySize)).Decode(&rel); err != nil {
		return nil, err
	}
	if !releaseBelongsToCLIChannel(rel, cliReleaseStable) || !releaseHasCompleteCLIAssets(rel) {
		return nil, fmt.Errorf("release %q is not an installable stable release", rel.TagName)
	}
	st.ETag = resp.Header.Get("ETag")
	st.Release = &rel
	return &rel, nil
}

// check returns the offer when a newer, not yet declined release exists. Every
// failure returns nil so startup carries on as if the check never ran.
func (u startupUpdater) check(ctx context.Context) *startupUpdateOffer {
	if !u.enabled {
		return nil
	}
	cur, ok := normalizeVersion(u.version)
	if !ok {
		return nil
	}
	if u.managed != nil && u.managed() != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, startupUpdateBudget)
	defer cancel()
	st := loadStartupUpdateState(u.path)
	rel, err := u.fetchLatestCached(ctx, &st)
	if err != nil {
		return nil
	}
	saveStartupUpdateState(u.path, st)
	latest, ok := normalizeVersion(rel.TagName)
	if !ok || !isNewerReleaseVersion(latest, cur) {
		return nil
	}
	if st.Skipped != "" && semver.IsValid(st.Skipped) && semver.Compare(latest, st.Skipped) <= 0 {
		return nil
	}
	return &startupUpdateOffer{release: rel, current: cur, latest: latest, client: u.installClient, state: st, path: u.path}
}

// startupUpdateResult is the answer to the prompt.
type startupUpdateResult int

const (
	startupUpdateDeclined startupUpdateResult = iota
	startupUpdateInstalled
	startupUpdateFailed
)

// prompt asks once. Yes installs through the same verified path as `upgrade`.
// Anything else, including end of input, counts as no and is remembered so the
// same release is never offered again.
func (o *startupUpdateOffer) prompt(in io.Reader, out io.Writer, install func(*http.Client, *ghRelease, string, string) int) startupUpdateResult {
	fmt.Fprintf(out, "sift-code %s is available (you have %s). Install it now? [y/N] ", o.latest, o.current)
	line, _ := bufio.NewReader(in).ReadString('\n')
	if answer := strings.ToLower(strings.TrimSpace(line)); answer != "y" && answer != "yes" {
		o.state.Skipped = o.latest
		saveStartupUpdateState(o.path, o.state)
		fmt.Fprintln(out)
		return startupUpdateDeclined
	}
	if install(o.client, o.release, o.current, o.latest) != 0 {
		return startupUpdateFailed
	}
	fmt.Fprintln(out, "Restarting sift-code with the new version...")
	return startupUpdateInstalled
}

// startStartupUpdateCheck begins the check in the background and returns a
// channel that yields the offer, or nil, exactly once. The setting is read
// first so a user who has not opted in never touches the network.
func startStartupUpdateCheck(version string) <-chan *startupUpdateOffer {
	ch := make(chan *startupUpdateOffer, 1)
	cfg, err := config.Load()
	if err != nil || cfg == nil || !cfg.CLI.AutoUpdate {
		ch <- nil
		return ch
	}
	c, err := netclient.NewHTTPClient(cfg.NetworkProxySpec(), netclient.TransportOptions{
		ResponseHeaderTimeout: startupUpdateBudget,
		DialTimeout:           startupUpdateConnect,
	})
	if err != nil {
		ch <- nil
		return ch
	}
	c.CheckRedirect = redirectguard.Follow(cliUpgradeHosts...)
	ic, err := netclient.NewHTTPClient(cfg.NetworkProxySpec(), netclient.TransportOptions{ResponseHeaderTimeout: upgradeTimeout})
	if err != nil {
		ch <- nil
		return ch
	}
	ic.CheckRedirect = redirectguard.Follow(cliUpgradeHosts...)
	u := startupUpdater{enabled: true, version: version, url: ghAPILatestRelease, path: startupUpdateStatePath(), client: c, installClient: ic, managed: checkSelfReplaceable}
	go func() { ch <- u.check(context.Background()) }()
	return ch
}

// offerStartupUpdate waits for the background check, then prompts if it found a
// release. It never waits past the check's own time budget, and returns true
// when a new version was installed so the caller can restart into it.
func offerStartupUpdate(ch <-chan *startupUpdateOffer, in io.Reader, out io.Writer) bool {
	if offer := <-ch; offer != nil {
		return offer.prompt(in, out, applyCLIRelease) == startupUpdateInstalled
	}
	return false
}

var reexecUpdatedBinary = defaultReexecUpdatedBinary

func reexecBinaryPath() (string, error) {
	exe, err := upgradeExecutable()
	if err != nil {
		return "", fmt.Errorf("locate executable: %w", err)
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	resolved, err := resolveSymlinks(exe)
	if err != nil {
		return exe, nil
	}
	return resolved, nil
}

func defaultReexecUpdatedBinary() error {
	exe, err := reexecBinaryPath()
	if err != nil {
		return err
	}
	return execUpdatedProcess(exe, os.Args, os.Environ())
}
