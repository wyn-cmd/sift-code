package sift

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Intel feed file names inside the intel directory "sift-code intel update" fills.
const (
	IntelKEVFile  = "known_exploited_vulnerabilities.json"
	IntelEPSSFile = "epss_scores-current.csv.gz"
)

// Feed URLs "sift-code intel update" downloads; nothing else in sift-code reads them.
const (
	IntelKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	IntelEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// ErrIntelFeed: a downloaded feed does not have the shape its publisher documents.
var ErrIntelFeed = errors.New("intel feed is malformed")

// IntelEndpoint names the directory of cached exploitation feeds. Tools only
// read it; the network is reached by "sift-code intel update" alone.
type IntelEndpoint struct {
	Dir string
}

// IntelStatus describes what the cache holds, for doctor and the tools.
type IntelStatus struct {
	Dir         string    `json:"dir,omitempty"`
	KEVVersion  string    `json:"kev_version,omitempty"`
	KEVCount    int       `json:"kev_count,omitempty"`
	KEVFetched  time.Time `json:"kev_fetched,omitempty"`
	EPSSDate    string    `json:"epss_date,omitempty"`
	EPSSFetched time.Time `json:"epss_fetched,omitempty"`
}

// Cached reports whether either feed is present.
func (s IntelStatus) Cached() bool { return s.KEVVersion != "" || s.EPSSDate != "" }

// intelInfo is what the feeds say about one CVE.
type intelInfo struct {
	kev        bool
	ransomware bool
	epss       float64
	percentile float64
	scored     bool
}

type kevFeed struct {
	CatalogVersion  string `json:"catalogVersion"`
	Count           int    `json:"count"`
	Vulnerabilities []struct {
		CVEID                      string `json:"cveID"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// ParseKEV checks a CISA KEV catalogue and returns its version and size.
func ParseKEV(b []byte) (version string, count int, err error) {
	f, err := decodeKEV(b)
	if err != nil {
		return "", 0, err
	}
	return f.CatalogVersion, len(f.Vulnerabilities), nil
}

func decodeKEV(b []byte) (kevFeed, error) {
	var f kevFeed
	if err := json.Unmarshal(b, &f); err != nil {
		return f, fmt.Errorf("%w: KEV: %w", ErrIntelFeed, err)
	}
	if f.CatalogVersion == "" || len(f.Vulnerabilities) == 0 {
		return f, fmt.Errorf("%w: KEV catalogue has no version or no vulnerabilities", ErrIntelFeed)
	}
	return f, nil
}

// EPSSScoreDate reads the score date from the first line of an EPSS CSV and
// checks the column header that follows it.
func EPSSScoreDate(r *bufio.Reader) (string, error) {
	first, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("%w: EPSS: %w", ErrIntelFeed, err)
	}
	date := ""
	for kv := range strings.SplitSeq(strings.TrimPrefix(strings.TrimSpace(first), "#"), ",") {
		if k, v, ok := strings.Cut(kv, ":"); ok && k == "score_date" {
			date = v
		}
	}
	header, err := r.ReadString('\n')
	if err != nil || strings.TrimSpace(header) != "cve,epss,percentile" || date == "" {
		return "", fmt.Errorf("%w: EPSS header is not cve,epss,percentile after a score_date line", ErrIntelFeed)
	}
	if t, err := time.Parse(time.RFC3339, date); err == nil {
		date = t.UTC().Format("2006-01-02")
	}
	return date, nil
}

// ProbeIntel reads the cache's metadata without loading every row.
func ProbeIntel(dir string) IntelStatus {
	st := IntelStatus{Dir: dir}
	if dir == "" {
		return st
	}
	kevPath := filepath.Join(dir, IntelKEVFile)
	if b, err := os.ReadFile(kevPath); err == nil {
		if v, n, err := ParseKEV(b); err == nil {
			st.KEVVersion, st.KEVCount = v, n
			if fi, err := os.Stat(kevPath); err == nil {
				st.KEVFetched = fi.ModTime()
			}
		}
	}
	epssPath := filepath.Join(dir, IntelEPSSFile)
	if f, err := os.Open(epssPath); err == nil {
		defer f.Close()
		if zr, err := gzip.NewReader(f); err == nil {
			if d, err := EPSSScoreDate(bufio.NewReader(zr)); err == nil {
				st.EPSSDate = d
				if fi, err := os.Stat(epssPath); err == nil {
					st.EPSSFetched = fi.ModTime()
				}
			}
		}
	}
	return st
}

// lookup answers for ids only, streaming the EPSS file rather than holding
// every score in memory.
func (e IntelEndpoint) lookup(ids []string) (map[string]intelInfo, IntelStatus) {
	st := ProbeIntel(e.Dir)
	out := map[string]intelInfo{}
	if !st.Cached() || len(ids) == 0 {
		return out, st
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[strings.ToUpper(id)] = true
	}
	if b, err := os.ReadFile(filepath.Join(e.Dir, IntelKEVFile)); err == nil {
		if f, err := decodeKEV(b); err == nil {
			for _, v := range f.Vulnerabilities {
				id := strings.ToUpper(v.CVEID)
				if want[id] {
					info := out[id]
					info.kev, info.ransomware = true, strings.EqualFold(v.KnownRansomwareCampaignUse, "Known")
					out[id] = info
				}
			}
		}
	}
	readEPSS(filepath.Join(e.Dir, IntelEPSSFile), want, out)
	return out, st
}

func readEPSS(path string, want map[string]bool, out map[string]intelInfo) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return
	}
	r := bufio.NewReaderSize(zr, 1<<16)
	if _, err := EPSSScoreDate(r); err != nil {
		return
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		id, rest, ok := strings.Cut(line, ",")
		if !ok || !want[id] {
			continue
		}
		score, pct, _ := strings.Cut(rest, ",")
		s, err1 := strconv.ParseFloat(score, 64)
		p, err2 := strconv.ParseFloat(pct, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		info := out[id]
		info.epss, info.percentile, info.scored = s, p, true
		out[id] = info
	}
}

// label renders what the feeds say about one CVE, or "" when they say nothing.
func (i intelInfo) label() string {
	var parts []string
	if i.kev {
		k := "KEV"
		if i.ransomware {
			k += ", ransomware"
		}
		parts = append(parts, k)
	}
	if i.scored {
		parts = append(parts, fmt.Sprintf("EPSS %.2f p%.0f", i.epss, i.percentile*100))
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, "; ") + "]"
}

// intelSummary is the one line that says which feeds answered and how old they are.
func intelSummary(st IntelStatus) string {
	if !st.Cached() {
		return "intel: no exploitation feeds cached; the user can run: sift-code intel update"
	}
	var parts []string
	if st.KEVVersion != "" {
		parts = append(parts, "CISA KEV "+st.KEVVersion)
	}
	if st.EPSSDate != "" {
		parts = append(parts, "EPSS "+st.EPSSDate)
	}
	return "intel: " + strings.Join(parts, ", ")
}
