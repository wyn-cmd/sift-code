package sift

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	plasoDefaultRows = 200
	plasoMaxRows     = 2000
	plasoDefaultSecs = 900
	plasoMaxSecs     = 3600
	plasoExtractFail = 3
	plasoSortFail    = 4
	plasoMessageCols = 300
)

// plasoScript extracts events into a plaso store under the tmpfs, then writes
// them as CSV. Every value arrives as a positional parameter the Go side has
// vetted: $1 parsers, $2 an optional event filter, $3 an optional --no_vss,
// $4 the worker count. The two stages exit with distinct codes.
const plasoScript = `log2timeline.py --unattended --quiet --status_view none --workers "$4" --logfile /tmp/l2t.log.gz --parsers "$1" $3 --storage_file /tmp/t.plaso /evidence/image >/dev/null 2>/tmp/l2t.err || { tail -c 4000 /tmp/l2t.err >&2; exit 3; }
psort.py --unattended --quiet --status_view none --logfile /tmp/ps.log.gz -o dynamic --fields datetime,timestamp_desc,parser,display_name,message -w /tmp/out.csv /tmp/t.plaso ${2:+"$2"} >/dev/null 2>/tmp/ps.err || { tail -c 4000 /tmp/ps.err >&2; exit 4; }
cat /tmp/out.csv`

// plasoPresets are the upstream parser presets; plasoParsers the individual
// parsers. Both are fixed lists so a model cannot pass an option through them.
var plasoPresets = []string{"android", "atlassian", "ios", "linux", "macos", "mactime", "webhist", "win_gen", "win7", "win7_slow", "winxp", "winxp_slow"}

var plasoParsers = []string{
	"android_app_usage", "asl_log", "bencode", "binary_cookies", "bodyfile", "bsm_log", "chrome_cache", "chrome_preferences",
	"cups_ipp", "custom_destinations", "czip", "discord_ios", "esedb", "filestat", "firefox_cache", "firefox_cache2",
	"fish_history", "fseventsd", "ivanti_vc0", "java_idx", "jsonl", "lnk", "locate_database", "mac_keychain",
	"mcafee_protection", "mft", "msiecf", "networkminer_fileinfo", "olecf", "onedrive_log", "opera_global",
	"opera_typed_history", "pe", "plist", "pls_recall", "prefetch", "recycle_bin", "recycle_bin_info2", "rplog",
	"simatic_s7", "spotlight_storedb", "sqlite", "symantec_scanlog", "systemd_journal", "text", "trendmicro_url",
	"trendmicro_vd", "unified_logging", "usnjrnl", "utmp", "utmpx", "wincc_sys", "windefender_history", "winevt",
	"winevtx", "winjob", "winpca_db0", "winpca_dic", "winreg",
}

type plasoTimelineArgs struct {
	Image          string `json:"image"`
	Parsers        string `json:"parsers"`
	After          string `json:"after"`
	Before         string `json:"before"`
	VSS            bool   `json:"vss"`
	Filter         string `json:"filter"`
	MaxRows        int    `json:"max_rows"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// validatePlasoParsers returns the comma-joined parser list, defaulting to
// filestat, the fast file-system-times parser.
func validatePlasoParsers(spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "filestat", nil
	}
	var out []string
	for _, p := range strings.Split(spec, ",") {
		p = strings.TrimSpace(p)
		if !slices.Contains(plasoPresets, p) && !slices.Contains(plasoParsers, p) {
			return "", diskReject("parser %q (presets: %s; parsers: %s)", p, strings.Join(plasoPresets, ", "), strings.Join(plasoParsers, ", "))
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return strings.Join(out, ","), nil
}

func parsePlasoTime(field, s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, strings.TrimSpace(s), time.UTC); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, diskReject("%s %q is not a date (use 2026-03-01 or 2026-03-01T09:30:00Z)", field, s)
}

// plasoEventFilter builds psort's event filter from the two bounds, or "" when
// neither is set. The times are re-formatted from parsed values.
func plasoEventFilter(after, before string) (string, error) {
	var parts []string
	var lo, hi time.Time
	if strings.TrimSpace(after) != "" {
		t, err := parsePlasoTime("after", after)
		if err != nil {
			return "", err
		}
		lo = t
		parts = append(parts, "date >= DATETIME('"+t.Format("2006-01-02T15:04:05")+"')")
	}
	if strings.TrimSpace(before) != "" {
		t, err := parsePlasoTime("before", before)
		if err != nil {
			return "", err
		}
		hi = t
		parts = append(parts, "date < DATETIME('"+t.Format("2006-01-02T15:04:05")+"')")
	}
	if !lo.IsZero() && !hi.IsZero() && !lo.Before(hi) {
		return "", diskReject("after must be earlier than before")
	}
	return strings.Join(parts, " AND "), nil
}

func (h *diskHost) plasoWorkers(ep DiskEndpoint) string {
	n, _ := strconv.ParseFloat(ep.CPUs, 64)
	return strconv.Itoa(min(max(int(n), 1), 8))
}

type plasoTimelineTool struct {
	host *diskHost
}

func newPlasoTimelineTool(root string, ep DiskEndpoint) *plasoTimelineTool {
	return &plasoTimelineTool{host: newDiskHost(root, ep)}
}

func (t *plasoTimelineTool) Name() string { return "plaso_timeline" }

func (t *plasoTimelineTool) ReadOnly() bool { return true }

func (t *plasoTimelineTool) Description() string {
	return "Build a forensic super-timeline of a disk image with plaso (log2timeline & psort) inside an isolated, networkless container: read-only image mount, work space in memory only, fixed parser allow-list. Merges file-system times with parsed artifacts (event logs, registry, browser history, prefetch, logs) into one time-ordered list. Slow on large images; narrow with parsers & a time window."
}

func (t *plasoTimelineTool) Schema() json.RawMessage {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"image": map[string]any{"type": "string", "description": "Workspace-relative path to a single-file disk image."},
			"parsers": map[string]any{
				"type":        "string",
				"description": "Comma-separated plaso presets or parsers. Default filestat (file system times only, fast). Presets: " + strings.Join(plasoPresets, ", ") + ". Individual parsers include winevtx, prefetch, winreg, lnk, sqlite, systemd_journal.",
			},
			"after":           map[string]any{"type": "string", "description": "Only events at or after this UTC time (2026-03-01 or 2026-03-01T09:30:00Z)."},
			"before":          map[string]any{"type": "string", "description": "Only events before this UTC time."},
			"vss":             map[string]any{"type": "boolean", "description": "Also process Windows Volume Shadow Copies (default off; much slower)."},
			"filter":          map[string]any{"type": "string", "description": "Case-insensitive substring a row must contain, applied before max_rows."},
			"max_rows":        map[string]any{"type": "integer", "description": "Rows to return (default 200, max 2000)."},
			"timeout_seconds": map[string]any{"type": "integer", "description": "Container timeout in seconds (default 900, max 3600)."},
		},
		"required": []string{"image"},
	}
	b, _ := json.Marshal(schema)
	return json.RawMessage(b)
}

func (t *plasoTimelineTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var in plasoTimelineArgs
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("plaso_timeline: invalid args: %w", err)
	}
	parsers, err := validatePlasoParsers(in.Parsers)
	if err != nil {
		return "", fmt.Errorf("plaso_timeline: %w", err)
	}
	filter, err := plasoEventFilter(in.After, in.Before)
	if err != nil {
		return "", fmt.Errorf("plaso_timeline: %w", err)
	}
	evidence, err := resolveEvidenceFile(t.host.root, in.Image, ErrDiskEvidenceFile)
	if err != nil {
		return "", fmt.Errorf("plaso_timeline: %w", err)
	}
	ep, bin, image, err := t.host.ready(ctx, diskPlaso)
	if err != nil {
		return "", fmt.Errorf("plaso_timeline: %w", err)
	}
	novss := "--no_vss"
	if in.VSS {
		novss = ""
	}
	res, err := t.host.runIn(ctx, ep, bin, diskRun{
		image: image, entrypoint: "sh", evidence: evidence, tmpfs: "2g",
		args: []string{"-c", plasoScript, "sh", parsers, filter, novss, t.host.plasoWorkers(ep)},
	}, clampTimeout(in.TimeoutSeconds, plasoDefaultSecs, plasoMaxSecs))
	if err != nil {
		return "", fmt.Errorf("plaso_timeline: %w", err)
	}
	switch res.exitCode {
	case 0:
	case plasoExtractFail:
		return "", fmt.Errorf("plaso_timeline: log2timeline failed on %s: %w (%s)", filepath.Base(in.Image), ErrDiskOutput, stderrTail(res.stderr))
	case plasoSortFail:
		return "", fmt.Errorf("plaso_timeline: psort failed after extraction: %w (%s)", ErrDiskOutput, stderrTail(res.stderr))
	default:
		return "", fmt.Errorf("plaso_timeline: container exited %d: %w (%s)", res.exitCode, ErrDiskOutput, stderrTail(res.stderr))
	}
	cols, rows, dropped, err := parsePlasoCSV(res.stdout, res.truncated)
	if err != nil {
		return "", fmt.Errorf("plaso_timeline: %w", err)
	}
	total := len(rows)
	label := fmt.Sprintf("plaso timeline of %s (parsers: %s)", filepath.Base(in.Image), parsers)
	if f := strings.TrimSpace(in.Filter); f != "" {
		rows = filterVolatilityRows(rows, f)
		label = fmt.Sprintf("%s (filter=%q matched %d/%d)", label, f, len(rows), total)
	}
	out := renderRows(label, cols, rows, clampCount(in.MaxRows, plasoDefaultRows, plasoMaxRows))
	if res.truncated {
		out += fmt.Sprintf("\n(the timeline reached the 16 MiB cap after %d events and the last partial event was dropped; narrow with after, before or parsers)\n", total+dropped)
	}
	if res.stderr != "" {
		out += "\n(plaso reported: " + stderrTail(res.stderr) + ")\n"
	}
	return capRender(out), nil
}

// parsePlasoCSV reads psort's dynamic output. When the output was cut at the
// cap its last record may be partial, so that record is dropped & counted.
func parsePlasoCSV(out []byte, cut bool) (cols []string, rows [][]string, dropped int, err error) {
	r := csv.NewReader(strings.NewReader(string(out)))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	records, readErr := r.ReadAll()
	if readErr != nil {
		return nil, nil, 0, fmt.Errorf("%w: %w", ErrDiskOutput, readErr)
	}
	if len(records) == 0 {
		return nil, nil, 0, fmt.Errorf("%w: psort wrote no header", ErrDiskOutput)
	}
	if cut && len(records) > 1 {
		records = records[:len(records)-1]
		dropped = 1
	}
	cols = []string{"datetime", "type", "parser", "source", "message"}
	for _, rec := range records[1:] {
		row := make([]string, len(cols))
		for i := range cols {
			if i < len(rec) {
				row[i] = rec[i]
			}
		}
		row[4] = oneLine(row[4], plasoMessageCols)
		rows = append(rows, row)
	}
	return cols, rows, dropped, nil
}
