package cli

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"reasonix/internal/base/netclient"
	"reasonix/internal/contract/config"
	"reasonix/internal/safety/redirectguard"
	"reasonix/internal/tools/sift"
)

const intelUsage = "usage: sift-code intel update | status"

// intelMaxBytes bounds each feed download; the KEV catalogue is about 1.5 MB
// and the EPSS file about 3 MB.
const intelMaxBytes = 64 << 20

var intelHosts = []string{"www.cisa.gov", "epss.empiricalsecurity.com"}

func intelCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, intelUsage)
		return 2
	}
	switch args[0] {
	case "status":
		fmt.Fprint(stdout, renderIntelStatus(sift.ProbeIntel(config.LoadForEdit(config.UserConfigPath()).Sift.Intel.Dir), time.Now()))
		return 0
	case "update":
		return intelUpdate(stdout, stderr)
	}
	fmt.Fprintln(stderr, intelUsage)
	return 2
}

func renderIntelStatus(st sift.IntelStatus, now time.Time) string {
	if !st.Cached() {
		return "intel: no feeds cached; run: sift-code intel update\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "intel: %s\n", st.Dir)
	if st.KEVVersion != "" {
		fmt.Fprintf(&b, "CISA KEV: catalogue %s, %d entries, fetched %s ago\n", st.KEVVersion, st.KEVCount, now.Sub(st.KEVFetched).Round(time.Hour))
	}
	if st.EPSSDate != "" {
		fmt.Fprintf(&b, "EPSS: scores of %s, fetched %s ago\n", st.EPSSDate, now.Sub(st.EPSSFetched).Round(time.Hour))
	}
	return b.String()
}

func intelUpdate(stdout, stderr io.Writer) int {
	cache, err := os.UserCacheDir()
	if err != nil {
		fmt.Fprintln(stderr, "intel update:", err)
		return 1
	}
	dir := filepath.Join(cache, "sift-code", "intel")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintln(stderr, "intel update:", err)
		return 1
	}
	c, err := netclient.NewHTTPClient(config.LoadForEdit(config.UserConfigPath()).NetworkProxySpec(), netclient.TransportOptions{ResponseHeaderTimeout: 60 * time.Second})
	if err != nil {
		fmt.Fprintln(stderr, "intel update:", err)
		return 1
	}
	c.CheckRedirect = redirectguard.Follow(intelHosts...)
	feeds := []struct {
		name, url, file string
		check           func([]byte) error
	}{
		{"CISA KEV", sift.IntelKEVURL, sift.IntelKEVFile, func(b []byte) error { _, _, err := sift.ParseKEV(b); return err }},
		{"EPSS", sift.IntelEPSSURL, sift.IntelEPSSFile, checkEPSS},
	}
	for _, f := range feeds {
		fmt.Fprintf(stdout, "fetching %s: %s\n", f.name, f.url)
		body, err := fetchIntel(c, f.url)
		if err == nil {
			err = f.check(body)
		}
		if err == nil {
			err = writeAtomic(filepath.Join(dir, f.file), body)
		}
		if err != nil {
			fmt.Fprintf(stderr, "intel update: %s: %v\n", f.name, err)
			return 1
		}
	}
	unlock := config.LockUserConfigEdits()
	defer unlock()
	path := config.UserConfigPath()
	cfg := config.LoadForEdit(path)
	cfg.Sift.Intel.Dir = dir
	if err := cfg.SaveTo(path); err != nil {
		fmt.Fprintln(stderr, "intel update:", err)
		return 1
	}
	fmt.Fprint(stdout, renderIntelStatus(sift.ProbeIntel(dir), time.Now()))
	return 0
}

func fetchIntel(c *http.Client, url string) ([]byte, error) {
	resp, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, intelMaxBytes+1))
	if err == nil && len(b) > intelMaxBytes {
		err = fmt.Errorf("GET %s: larger than %d bytes", url, intelMaxBytes)
	}
	return b, err
}

func checkEPSS(b []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("%w: EPSS is not gzip: %w", sift.ErrIntelFeed, err)
	}
	_, err = sift.EPSSScoreDate(bufio.NewReader(zr))
	return err
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
