package sift

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

type iocExtractTool struct {
	root  string
	intel IntelEndpoint
}

func newIOCExtractTool(root string, intel IntelEndpoint) *iocExtractTool {
	return &iocExtractTool{root: root, intel: intel}
}

const (
	iocMaxFileBytes = 32 << 20
	iocMaxFiles     = 2000
)

var iocKinds = []string{"url", "domain", "ipv4", "ipv6", "email", "sha256", "sha1", "md5", "cve"}

func (t *iocExtractTool) Name() string { return "ioc_extract" }
func (t *iocExtractTool) Description() string {
	return "Extract indicators of compromise (URLs, domains, IPv4/IPv6, email addresses, MD5/SHA-1/SHA-256 hashes, CVE IDs) from workspace files, de-duplicated with a count and the first file:line each appears on. Reads defanged input (hxxp, [.], [at]) and prints indicators defanged so they are safe to paste into tickets and chat, unless defang=false. CVE IDs are marked from the locally cached CISA KEV and EPSS feeds when present. Offline: nothing is looked up on the network."
}
func (t *iocExtractTool) ReadOnly() bool { return true }
func (t *iocExtractTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative file or directory (default: workspace root)." },
    "types": { "type": "array", "items": { "type": "string", "enum": ["url", "domain", "ipv4", "ipv6", "email", "sha256", "sha1", "md5", "cve"] }, "description": "Indicator kinds to report (default all)." },
    "include_private": { "type": "boolean", "description": "Also report private, loopback, and link-local addresses (default false)." },
    "defang": { "type": "boolean", "description": "Print indicators defanged, e.g. example[.]com and hxxps:// (default true)." },
    "max_per_type": { "type": "integer", "description": "Indicators to list per kind (default 50, max 500)." }
  }
}`)
}

var (
	iocURL    = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s"'<>()\[\]{}\\^\x60|]+`)
	iocEmail  = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b`)
	iocDomain = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b`)
	iocIPv4   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	iocIPv6   = regexp.MustCompile(`(?i)[0-9a-f]*(?::[0-9a-f]*){2,8}`)
	iocHex    = regexp.MustCompile(`(?i)\b[0-9a-f]{32}(?:[0-9a-f]{8})?(?:[0-9a-f]{24})?\b`)
	iocCVE    = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
)

// iocFileSuffixes are extensions that are also top-level domains; a bare name
// ending in one is far more often a file than a host.
var iocFileSuffixes = map[string]bool{
	"md": true, "py": true, "sh": true, "rs": true, "pl": true, "so": true, "zip": true, "mov": true, "ps": true, "cs": true,
}

type iocHit struct {
	kind, value, first string
	count              int
}

type iocSet struct {
	hits  map[string]*iocHit
	order []string
	priv  bool
}

func (s *iocSet) add(kind, value, where string) {
	key := kind + "\x00" + value
	if h, ok := s.hits[key]; ok {
		h.count++
		return
	}
	s.hits[key] = &iocHit{kind: kind, value: value, first: where, count: 1}
	s.order = append(s.order, key)
}

var (
	refangMarks = strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".", "[://]", "://", "[:]", ":",
		"[@]", "@", "[at]", "@", "(at)", "@")
	refangSchemes = strings.NewReplacer("hxxps://", "https://", "hXXps://", "https://", "hxxp://", "http://", "hXXp://", "http://")
)

// Refang undoes the common defanging conventions so indicators match.
func Refang(s string) string {
	s = refangMarks.Replace(s)
	return refangSchemes.Replace(s)
}

// Defang makes an indicator inert in documents and chat.
func Defang(kind, v string) string {
	switch kind {
	case "url":
		v = strings.Replace(v, "http", "hxxp", 1)
		scheme, rest, ok := strings.Cut(v, "://")
		if !ok {
			return v
		}
		host, path, _ := strings.Cut(rest, "/")
		out := scheme + "[://]" + strings.ReplaceAll(host, ".", "[.]")
		if path != "" {
			out += "/" + path
		}
		return out
	case "domain", "ipv4":
		return strings.ReplaceAll(v, ".", "[.]")
	case "email":
		u, d, _ := strings.Cut(v, "@")
		return u + "[@]" + strings.ReplaceAll(d, ".", "[.]")
	case "ipv6":
		return strings.ReplaceAll(v, ":", "[:]")
	}
	return v
}

func (s *iocSet) scanLine(line, where string) {
	line = Refang(line)
	taken := map[string]bool{}
	for _, u := range iocURL.FindAllString(line, -1) {
		u = strings.TrimRight(u, ".,;:!?")
		s.add("url", u, where)
		if h := urlHost(u); h != "" {
			taken[strings.ToLower(h)] = true
		}
	}
	for _, e := range iocEmail.FindAllString(line, -1) {
		e = strings.ToLower(e)
		s.add("email", e, where)
		_, d, _ := strings.Cut(e, "@")
		taken[d] = true
	}
	for _, ip := range iocIPv4.FindAllString(line, -1) {
		taken[ip] = true
		if s.priv || publicIP(net.ParseIP(ip)) {
			s.add("ipv4", ip, where)
		}
	}
	for _, loc := range iocIPv6.FindAllStringIndex(line, -1) {
		cand := line[loc[0]:loc[1]]
		if !ipv6Shaped(line, loc[0], cand) {
			continue
		}
		ip := net.ParseIP(strings.Trim(cand, ":"))
		if strings.HasPrefix(cand, "::") || strings.HasSuffix(cand, "::") {
			ip = net.ParseIP(cand)
		}
		if ip == nil || ip.To4() != nil {
			continue
		}
		if s.priv || publicIP(ip) {
			s.add("ipv6", strings.ToLower(ip.String()), where)
		}
	}
	for _, d := range iocDomain.FindAllString(line, -1) {
		d = strings.ToLower(d)
		if !taken[d] && plausibleDomain(d) {
			s.add("domain", d, where)
		}
	}
	for _, h := range iocHex.FindAllString(line, -1) {
		switch len(h) {
		case 32:
			s.add("md5", strings.ToLower(h), where)
		case 40:
			s.add("sha1", strings.ToLower(h), where)
		case 64:
			s.add("sha256", strings.ToLower(h), where)
		}
	}
	for _, c := range iocCVE.FindAllString(line, -1) {
		s.add("cve", strings.ToUpper(c), where)
	}
}

// ipv6Shaped drops scope operators such as std:: by asking for two non-empty
// groups and a start that is not inside a word.
func ipv6Shaped(line string, start int, cand string) bool {
	if start > 0 {
		if c := line[start-1]; c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			return false
		}
	}
	groups := 0
	for g := range strings.SplitSeq(cand, ":") {
		if g != "" {
			groups++
		}
	}
	return groups >= 2
}

func urlHost(u string) string {
	_, rest, ok := strings.Cut(u, "://")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, "/")
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func publicIP(ip net.IP) bool {
	return ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsUnspecified() && !ip.IsMulticast()
}

// plausibleDomain keeps names under an ICANN suffix and drops file names.
func plausibleDomain(d string) bool {
	if net.ParseIP(d) != nil {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(d)
	if !icann || suffix == d {
		return false
	}
	labels := strings.Split(d, ".")
	return !(len(labels) == 2 && iocFileSuffixes[labels[1]])
}

func (t *iocExtractTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path           string   `json:"path"`
		Types          []string `json:"types"`
		IncludePrivate bool     `json:"include_private"`
		Defang         *bool    `json:"defang"`
		MaxPerType     int      `json:"max_per_type"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("ioc_extract: invalid args: %w", err)
	}
	for _, k := range args.Types {
		if !slices.Contains(iocKinds, k) {
			return "", fmt.Errorf("ioc_extract: type %q: want one of %s", k, strings.Join(iocKinds, ", "))
		}
	}
	rel, err := scannerHost{root: t.root}.confine(args.Path, ".")
	if err != nil {
		return "", fmt.Errorf("ioc_extract: %w", err)
	}
	set := &iocSet{hits: map[string]*iocHit{}, priv: args.IncludePrivate}
	files, err := t.walk(ctx, filepath.Join(t.root, rel), set)
	if err != nil {
		return "", fmt.Errorf("ioc_extract: %w", err)
	}
	defang := args.Defang == nil || *args.Defang
	return capRender(t.render(set, files, args.Types, defang, clampCount(args.MaxPerType, 50, 500))), nil
}

func (t *iocExtractTool) walk(ctx context.Context, start string, set *iocSet) (int, error) {
	files := 0
	err := filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if p != start && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || files >= iocMaxFiles {
			return nil
		}
		files++
		rel, _ := filepath.Rel(t.root, p)
		scanIOCFile(p, filepath.ToSlash(rel), set)
		return nil
	})
	return files, err
}

func scanIOCFile(abs, rel string, set *iocSet) {
	f, err := os.Open(abs)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(&limitedReader{r: f, n: iocMaxFileBytes})
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		set.scanLine(sc.Text(), fmt.Sprintf("%s:%d", rel, n))
	}
}

type limitedReader struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, fmt.Errorf("file larger than %d bytes: rest not read", iocMaxFileBytes)
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

func (t *iocExtractTool) render(set *iocSet, files int, types []string, defang bool, max int) string {
	want := map[string]bool{}
	for _, k := range types {
		want[k] = true
	}
	byKind := map[string][]*iocHit{}
	var cves []string
	for _, key := range set.order {
		h := set.hits[key]
		if len(want) > 0 && !want[h.kind] {
			continue
		}
		byKind[h.kind] = append(byKind[h.kind], h)
		if h.kind == "cve" {
			cves = append(cves, h.value)
		}
	}
	intel, st := t.intel.lookup(cves)
	var b strings.Builder
	fmt.Fprintf(&b, "ioc_extract: %d files read", files)
	for _, k := range iocKinds {
		if n := len(byKind[k]); n > 0 {
			fmt.Fprintf(&b, ", %s=%d", k, n)
		}
	}
	b.WriteString("\n")
	if len(cves) > 0 {
		b.WriteString(intelSummary(st) + "\n")
	}
	for _, k := range iocKinds {
		hits := byKind[k]
		if len(hits) == 0 {
			continue
		}
		sort.SliceStable(hits, func(i, j int) bool { return hits[i].count > hits[j].count })
		fmt.Fprintf(&b, "%s:\n", k)
		for i, h := range hits {
			if i == max {
				fmt.Fprintf(&b, "  ... %d more not listed\n", len(hits)-max)
				break
			}
			v := h.value
			if defang {
				v = Defang(k, v)
			}
			fmt.Fprintf(&b, "  - %s (x%d, first %s)%s\n", v, h.count, h.first, intel[h.value].label())
		}
	}
	return b.String()
}
