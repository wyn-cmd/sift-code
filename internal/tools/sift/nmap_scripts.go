package sift

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// nmapAllowedCategories are the NSE categories nmap_scan runs. A script must
// carry one of them & none of nmapForbiddenCategories.
var nmapAllowedCategories = []string{"safe", "default", "discovery", "version"}

var nmapForbiddenCategories = []string{"dos", "brute", "exploit", "intrusive", "fuzzer", "malware", "external", "broadcast"}

const (
	nmapMaxPorts   = 1024
	nmapMaxScripts = 20
)

var (
	nmapScriptName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	nmapDBEntry    = regexp.MustCompile(`Entry \{ filename = "([^"]+)\.nse", categories = \{([^}]*)\}`)
	nmapQuoted     = regexp.MustCompile(`"([a-z-]+)"`)
)

// parseNmapPorts turns the ports argument into nmap arguments & a label. Only
// top100, top1000, & lists of ports or ranges pass, so no protocol prefix or
// "-p-" sweeps reach nmap.
func parseNmapPorts(spec string) ([]string, string, error) {
	spec = strings.ToLower(strings.TrimSpace(spec))
	switch spec {
	case "", "top100":
		return []string{"--top-ports", "100"}, "top 100 ports", nil
	case "top1000":
		return []string{"--top-ports", "1000"}, "top 1000 ports", nil
	}
	total := 0
	var canon []string
	for _, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, errA := strconv.Atoi(lo)
		b := a
		var errB error
		if isRange {
			b, errB = strconv.Atoi(hi)
		}
		if errA != nil || errB != nil || a < 1 || b > 65535 || b < a || strings.ContainsAny(part, "+ ") {
			return nil, "", fmt.Errorf("%w: ports must be top100, top1000, or a list like 22,80,8000-8100, got %q", ErrNmapRejected, spec)
		}
		total += b - a + 1
		if total > nmapMaxPorts {
			return nil, "", fmt.Errorf("%w: at most %d ports per scan, got %q", ErrNmapRejected, nmapMaxPorts, spec)
		}
		canon = append(canon, part)
	}
	list := strings.Join(canon, ",")
	return []string{"-p", list}, "ports " + list, nil
}

// nmapDataDir is the directory holding nmap's scripts/ & script.db: NMAPDIR,
// else the first standard install location that has a script database.
func nmapDataDir(getenv func(string) string) string {
	cands := []string{getenv("NMAPDIR"), "/usr/share/nmap", "/usr/local/share/nmap", "/opt/homebrew/share/nmap", "/opt/local/share/nmap"}
	for _, dir := range cands {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "scripts", "script.db")); err == nil {
			return dir
		}
	}
	return ""
}

// ResolveNmapDataDir is the nmap data directory holding the script database, or "".
func ResolveNmapDataDir(getenv func(string) string) string { return nmapDataDir(getenv) }

// loadNmapScriptDB reads script.db into name -> categories.
func loadNmapScriptDB(dataDir string) (map[string][]string, error) {
	raw, err := os.ReadFile(filepath.Join(dataDir, "scripts", "script.db"))
	if err != nil {
		return nil, err
	}
	db := map[string][]string{}
	for _, m := range nmapDBEntry.FindAllStringSubmatch(string(raw), -1) {
		var cats []string
		for _, c := range nmapQuoted.FindAllStringSubmatch(m[2], -1) {
			cats = append(cats, c[1])
		}
		db[m[1]] = cats
	}
	return db, nil
}

// nmapScriptSelection builds --script from categories & script names. A
// category runs only scripts outside every forbidden category; a name must be
// in script.db with an allowed category & no forbidden one, & is passed as the
// absolute path of the file script.db lists, so a workspace file cannot shadow it.
func nmapScriptSelection(entries []string, dataDir string) (string, string, error) {
	if len(entries) == 0 {
		return "", "", nil
	}
	if len(entries) > nmapMaxScripts {
		return "", "", fmt.Errorf("%w: at most %d scripts or categories per scan", ErrNmapRejected, nmapMaxScripts)
	}
	var cats, names []string
	for _, raw := range entries {
		e := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".nse")
		switch {
		case slices.Contains(nmapAllowedCategories, e):
			if !slices.Contains(cats, e) {
				cats = append(cats, e)
			}
		case slices.Contains(nmapForbiddenCategories, e):
			return "", "", fmt.Errorf("%w: the %q script category never runs", ErrNmapRejected, e)
		case nmapScriptName.MatchString(e):
			if !slices.Contains(names, e) {
				names = append(names, e)
			}
		default:
			return "", "", fmt.Errorf("%w: %q is not a script name or an allowed category (%s)", ErrNmapRejected, raw, strings.Join(nmapAllowedCategories, ", "))
		}
	}
	var parts []string
	if len(cats) > 0 {
		parts = append(parts, "("+strings.Join(cats, " or ")+") and not ("+strings.Join(nmapForbiddenCategories, " or ")+")")
	}
	if len(names) > 0 {
		if dataDir == "" {
			return "", "", fmt.Errorf("%w: no nmap script database found; set NMAPDIR to the directory holding scripts/script.db", ErrNmapNoScripts)
		}
		db, err := loadNmapScriptDB(dataDir)
		if err != nil {
			return "", "", fmt.Errorf("%w: %w", ErrNmapNoScripts, err)
		}
		for _, name := range names {
			if err := checkNmapScript(name, db[name]); err != nil {
				return "", "", err
			}
			parts = append(parts, filepath.Join(dataDir, "scripts", name+".nse"))
		}
	}
	return strings.Join(parts, ","), "scripts " + strings.Join(append(cats, names...), ","), nil
}

func checkNmapScript(name string, cats []string) error {
	if cats == nil {
		return fmt.Errorf("%w: %q is not a script nmap ships", ErrNmapRejected, name)
	}
	for _, c := range cats {
		if slices.Contains(nmapForbiddenCategories, c) {
			return fmt.Errorf("%w: script %q is in the %q category, which never runs", ErrNmapRejected, name, c)
		}
	}
	if !slices.ContainsFunc(cats, func(c string) bool { return slices.Contains(nmapAllowedCategories, c) }) {
		return fmt.Errorf("%w: script %q is in %s, none of %s", ErrNmapRejected, name, strings.Join(cats, ","), strings.Join(nmapAllowedCategories, ", "))
	}
	return nil
}
