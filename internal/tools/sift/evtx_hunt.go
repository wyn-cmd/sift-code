package sift

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

type evtxHuntTool struct {
	h  scannerHost
	ep HayabusaEndpoint
}

// HayabusaEndpoint is where evtx_hunt finds Hayabusa's rule set when the call names none.
type HayabusaEndpoint struct {
	RulesDir string
}

// ErrHayabusaRules: no Hayabusa rule folder could be found for the run.
var ErrHayabusaRules = errors.New("hayabusa rules folder not found: pass rules, set HAYABUSA_RULES_DIR, or keep the rules folder beside the hayabusa binary")

// ResolveHayabusaRulesDir reads the operator's rule folder from HAYABUSA_RULES_DIR.
func ResolveHayabusaRulesDir(getenv func(string) string) string {
	return strings.TrimSpace(getenv("HAYABUSA_RULES_DIR"))
}

var (
	evtxLevels = []string{"informational", "low", "medium", "high", "critical"}
	evtxTime   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}( \d{2}:\d{2}:\d{2}( [+-]\d{2}:\d{2})?)?$`)
)

func newEvtxHuntTool(h scannerHost, ep HayabusaEndpoint) *evtxHuntTool {
	return &evtxHuntTool{h: h, ep: ep}
}

func (t *evtxHuntTool) Name() string { return "evtx_hunt" }
func (t *evtxHuntTool) Description() string {
	return "Hunt through Windows event logs (.evtx) with Hayabusa's Sigma-based detection rules (no shell, offline, read-only). Takes one .evtx file or a folder of them from the workspace and returns detections grouped by rule: level, rule title, count, first and last time, computers and event IDs, with a sample of the matched fields. min_level and a time window narrow the run. The rule set comes from the rules argument, HAYABUSA_RULES_DIR, or a rules folder beside the hayabusa binary."
}
func (t *evtxHuntTool) ReadOnly() bool { return true }
func (t *evtxHuntTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative .evtx file or folder of .evtx files." },
    "min_level": { "type": "string", "enum": ["informational", "low", "medium", "high", "critical"], "description": "Only load rules at or above this level (default: low)." },
    "since": { "type": "string", "description": "Only events from this time, YYYY-MM-DD or YYYY-MM-DD HH:MM:SS +00:00." },
    "until": { "type": "string", "description": "Only events up to this time, same format." },
    "rules": { "type": "string", "description": "Workspace-relative Hayabusa rules folder (default: HAYABUSA_RULES_DIR, else beside the binary)." },
    "max_findings": { "type": "integer", "description": "Rule groups to list (default 40, max 200)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 300, max 900)." }
  }
}`)
}

type evtxDetection struct {
	Timestamp string         `json:"Timestamp"`
	RuleTitle string         `json:"RuleTitle"`
	Level     string         `json:"Level"`
	Computer  string         `json:"Computer"`
	Channel   string         `json:"Channel"`
	EventID   int            `json:"EventID"`
	Details   map[string]any `json:"Details"`
}

func (t *evtxHuntTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string `json:"path"`
		MinLevel    string `json:"min_level"`
		Since       string `json:"since"`
		Until       string `json:"until"`
		Rules       string `json:"rules"`
		MaxFindings int    `json:"max_findings"`
		TimeoutSec  int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("evtx_hunt: invalid args: %w", err)
	}
	if strings.TrimSpace(args.Path) == "" {
		return "", fmt.Errorf("evtx_hunt: path: %w", orMissing(nil))
	}
	state, spec, cleanup, err := t.h.stateDir("sift-hayabusa-")
	if err != nil {
		return "", fmt.Errorf("evtx_hunt: %w", err)
	}
	defer cleanup()
	out := filepath.Join(state, "timeline.jsonl")
	argv, err := t.argv(args.Path, args.MinLevel, args.Since, args.Until, args.Rules, out)
	if err != nil {
		return "", fmt.Errorf("evtx_hunt: %w", err)
	}
	spec.Network = false
	res, err := t.h.runUnder(ctx, spec, "hayabusa", argv, nil, clampTimeout(args.TimeoutSec, 300, 900))
	if err != nil {
		return "", fmt.Errorf("evtx_hunt: %w", err)
	}
	body, rerr := os.ReadFile(out)
	if rerr != nil || res.exitCode != 0 {
		return "", fmt.Errorf("evtx_hunt: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr+"\n"+string(res.stdout)))
	}
	dets, err := parseEvtxTimeline(body)
	if err != nil {
		return "", fmt.Errorf("evtx_hunt: %w: %v", ErrScannerOutput, err)
	}
	return capRender(renderEvtx(dets, clampCount(args.MaxFindings, 40, 200))), nil
}

// rulesDir picks the rule folder: the call's, the operator's, or the one beside the binary.
func (t *evtxHuntTool) rulesDir(arg string) (string, error) {
	if strings.TrimSpace(arg) != "" {
		rel, err := t.h.confine(arg, "")
		if err != nil {
			return "", err
		}
		return filepath.Join(t.h.root, rel), nil
	}
	if t.ep.RulesDir != "" {
		return t.ep.RulesDir, nil
	}
	if bin, err := exec.LookPath("hayabusa"); err == nil {
		if real, err := filepath.EvalSymlinks(bin); err == nil {
			beside := filepath.Join(filepath.Dir(real), "rules")
			if fi, err := os.Stat(beside); err == nil && fi.IsDir() {
				return beside, nil
			}
		}
	}
	return "", ErrHayabusaRules
}

func (t *evtxHuntTool) argv(path, minLevel, since, until, rules, out string) ([]string, error) {
	target, err := t.h.confine(path, "")
	if err != nil {
		return nil, err
	}
	if minLevel == "" {
		minLevel = "low"
	}
	if !slices.Contains(evtxLevels, minLevel) {
		return nil, fmt.Errorf("min_level %q: want one of %s", minLevel, strings.Join(evtxLevels, ", "))
	}
	for name, v := range map[string]string{"since": since, "until": until} {
		if v != "" && !evtxTime.MatchString(v) {
			return nil, fmt.Errorf("%s %q: want YYYY-MM-DD or YYYY-MM-DD HH:MM:SS +00:00", name, v)
		}
	}
	dir, err := t.rulesDir(rules)
	if err != nil {
		return nil, err
	}
	flag := "-f"
	if fi, err := os.Stat(filepath.Join(t.h.root, target)); err == nil && fi.IsDir() {
		flag = "-d"
	}
	argv := []string{"dfir-timeline", flag, target, "-t", "jsonl", "-o", out, "-w", "-q", "-N", "-Q", "-C", "-U", "-m", minLevel, "-r", dir}
	if cfg := filepath.Join(dir, "config"); dirExists(cfg) {
		argv = append(argv, "-c", cfg)
	}
	if since != "" {
		argv = append(argv, "--timeline-start", since)
	}
	if until != "" {
		argv = append(argv, "--timeline-end", until)
	}
	return argv, nil
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func parseEvtxTimeline(body []byte) ([]evtxDetection, error) {
	var out []evtxDetection
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var d evtxDetection
		if err := json.Unmarshal(line, &d); err != nil {
			return nil, fmt.Errorf("timeline line %d: %w", n, err)
		}
		out = append(out, d)
	}
	return out, sc.Err()
}

type evtxGroup struct {
	title, level string
	count        int
	first, last  string
	computers    map[string]bool
	eventIDs     map[int]bool
	sample       map[string]any
}

func renderEvtx(dets []evtxDetection, max int) string {
	groups := map[string]*evtxGroup{}
	computers := map[string]bool{}
	for _, d := range dets {
		d.Level = evtxLevel(d.Level)
		key := d.Level + "\x00" + d.RuleTitle
		g := groups[key]
		if g == nil {
			g = &evtxGroup{title: d.RuleTitle, level: d.Level, first: d.Timestamp, last: d.Timestamp, computers: map[string]bool{}, eventIDs: map[int]bool{}, sample: d.Details}
			groups[key] = g
		}
		g.count++
		if d.Timestamp < g.first {
			g.first = d.Timestamp
		}
		if d.Timestamp > g.last {
			g.last = d.Timestamp
		}
		g.computers[d.Computer] = true
		g.eventIDs[d.EventID] = true
		computers[d.Computer] = true
	}
	list := make([]*evtxGroup, 0, len(groups))
	counts := map[string]int{}
	for _, g := range groups {
		list = append(list, g)
		counts[g.level] += g.count
	}
	sort.SliceStable(list, func(i, j int) bool {
		if ri, rj := severityRank(list[i].level), severityRank(list[j].level); ri != rj {
			return ri > rj
		}
		if list[i].count != list[j].count {
			return list[i].count > list[j].count
		}
		return list[i].title < list[j].title
	})
	var b strings.Builder
	fmt.Fprintf(&b, "evtx_hunt: %d detections from %d rules on %d computers (critical=%d high=%d medium=%d low=%d informational=%d)\n",
		len(dets), len(list), len(computers), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["informational"])
	for i, g := range list {
		if i == max {
			fmt.Fprintf(&b, "... %d more rules not listed (raise max_findings, raise min_level or narrow the time window)\n", len(list)-max)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s x%d, %s to %s, computers %s, event IDs %s\n    e.g. %s\n", strings.ToUpper(g.level), oneLine(g.title, 120), g.count, g.first, g.last,
			strings.Join(sortedKeys(g.computers), ","), joinInts(g.eventIDs), sampleDetails(g.sample))
	}
	return b.String()
}

// evtxLevel expands Hayabusa's abbreviated levels (crit, med, info).
func evtxLevel(l string) string {
	switch strings.ToLower(l) {
	case "crit":
		return "critical"
	case "med":
		return "medium"
	case "info":
		return "informational"
	}
	return strings.ToLower(l)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > 5 {
		out = append(out[:5], "…")
	}
	return out
}

func joinInts(m map[int]bool) string {
	ids := make([]int, 0, len(m))
	for k := range m {
		ids = append(ids, k)
	}
	sort.Ints(ids)
	parts := make([]string, 0, len(ids))
	for i, id := range ids {
		if i == 5 {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, fmt.Sprint(id))
	}
	return strings.Join(parts, ",")
}

// evtxNoise are Hayabusa fields that describe the binary or carry ids, not what happened.
var evtxNoise = []string{"Company", "Description", "Hashes", "Product", "FileVersion", "OriginalFileName", "LID", "LGUID", "PGUID", "ParentPGUID", "SrcPGUID", "TgtPGUID", "PID", "ParentPID", "SrcPID", "TgtPID"}

// evtxFirst are the fields worth reading first when a detection has them.
var evtxFirst = []string{"Cmdline", "ParentCmdline", "Proc", "ParentProc", "Path", "TgtPath", "User", "SrcIP", "TgtIP", "TgtPort", "Svc", "Command"}

// sampleDetails shows a few matched fields of one detection: the telling ones first, ids & file metadata last.
func sampleDetails(d map[string]any) string {
	keys := make([]string, 0, len(d))
	for k := range d {
		if !slices.Contains(evtxNoise, k) {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		pi, pj := slices.Index(evtxFirst, keys[i]), slices.Index(evtxFirst, keys[j])
		switch {
		case pi >= 0 && pj >= 0:
			return pi < pj
		case pi >= 0:
			return true
		case pj >= 0:
			return false
		}
		return keys[i] < keys[j]
	})
	var parts []string
	for _, k := range keys {
		if len(parts) == 4 {
			break
		}
		parts = append(parts, k+"="+oneLine(fmt.Sprint(d[k]), 100))
	}
	if len(parts) == 0 {
		return "(no field data)"
	}
	return strings.Join(parts, "; ")
}
