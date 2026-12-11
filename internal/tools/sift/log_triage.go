package sift

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type logTriageTool struct {
	root string
}

func newLogTriageTool(root string) *logTriageTool { return &logTriageTool{root: root} }

func (t *logTriageTool) Name() string { return "log_triage" }
func (t *logTriageTool) Description() string {
	return "Summarize a log file (syslog, auth.log, JSONL, HTTP access logs) into severity counts, top source IPs, HTTP 4xx/5xx counts, auth failure indicators, and deduplicated anomalous sample lines without flooding context."
}
func (t *logTriageTool) ReadOnly() bool { return true }
func (t *logTriageTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Relative path to the log file within the workspace." },
    "max_samples": { "type": "integer", "description": "Maximum anomalous sample lines to include (default: 15, max: 50)." },
    "filter": { "type": "string", "description": "Optional case-insensitive substring filter." }
  }
}`)
}

var (
	logIPv4Pat     = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	logHTTPStatPat = regexp.MustCompile(`(?:HTTP/[12](?:\.[01])?"\s+|\bstatus[=:]\s*)([45]\d{2})\b`)
	logAuthFailPat = regexp.MustCompile(`(?i)\b(failed password|authentication failure|invalid user|unauthorized|forbidden|access denied|bad credentials)\b`)
	logErrPat      = regexp.MustCompile(`(?i)\b(fatal|panic|crit|critical|error|err|exception|segfault)\b`)
	logWarnPat     = regexp.MustCompile(`(?i)\b(warn|warning|timeout|refused|denied|dropped)\b`)
)

func (t *logTriageTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path       string `json:"path"`
		MaxSamples int    `json:"max_samples"`
		Filter     string `json:"filter"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("log_triage: invalid args: %w", err)
	}
	if args.MaxSamples <= 0 {
		args.MaxSamples = 15
	}
	if args.MaxSamples > 50 {
		args.MaxSamples = 50
	}

	target, ok := resolveConfinedPath(t.root, args.Path)
	if !ok {
		return "", fmt.Errorf("log_triage: path %q escapes workspace root", args.Path)
	}
	f, err := os.Open(target)
	if err != nil {
		return "", fmt.Errorf("log_triage: %w", err)
	}
	defer f.Close()

	filterLower := strings.ToLower(strings.TrimSpace(args.Filter))
	ipCounts := map[string]int{}
	httpCounts := map[string]int{}
	var totalLines, matchedLines, errCount, warnCount, authFailCount int
	type sample struct {
		line int
		text string
	}
	var samples []sample
	seenSample := map[string]bool{}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		totalLines++
		line := sc.Text()
		if filterLower != "" && !strings.Contains(strings.ToLower(line), filterLower) {
			continue
		}
		matchedLines++

		for _, ip := range logIPv4Pat.FindAllString(line, 4) {
			ipCounts[ip]++
		}
		if m := logHTTPStatPat.FindStringSubmatch(line); len(m) >= 2 {
			httpCounts[m[1]]++
		}

		isAnomalous := false
		if logAuthFailPat.MatchString(line) {
			authFailCount++
			isAnomalous = true
		}
		if logErrPat.MatchString(line) {
			errCount++
			isAnomalous = true
		} else if logWarnPat.MatchString(line) {
			warnCount++
			isAnomalous = true
		}

		if isAnomalous && len(samples) < args.MaxSamples {
			key := normalizeLogSample(line)
			if !seenSample[key] {
				seenSample[key] = true
				clipped := line
				if len(clipped) > 220 {
					clipped = clipped[:220] + "…"
				}
				samples = append(samples, sample{line: totalLines, text: clipped})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("log_triage: read error: %w", err)
	}

	rel, _ := filepath.Rel(t.root, target)
	var b strings.Builder
	fmt.Fprintf(&b, "log_triage: %s (%d total lines", rel, totalLines)
	if filterLower != "" {
		fmt.Fprintf(&b, ", %d matching %q", matchedLines, args.Filter)
	}
	b.WriteString(")\n")
	fmt.Fprintf(&b, "severity: errors/fatal=%d, warnings=%d, auth_failures=%d\n", errCount, warnCount, authFailCount)

	if len(httpCounts) > 0 {
		b.WriteString("http_4xx_5xx: ")
		b.WriteString(formatTopCounts(httpCounts, 8))
		b.WriteByte('\n')
	}
	if len(ipCounts) > 0 {
		b.WriteString("top_ips: ")
		b.WriteString(formatTopCounts(ipCounts, 10))
		b.WriteByte('\n')
	}
	if len(samples) > 0 {
		b.WriteString("anomalous_samples:\n")
		for _, s := range samples {
			fmt.Fprintf(&b, "  L%d: %s\n", s.line, s.text)
		}
	}
	return b.String(), nil
}

func normalizeLogSample(s string) string {
	// Strip leading timestamps/numbers so repeated log templates deduplicate cleanly.
	fields := strings.Fields(s)
	if len(fields) > 4 {
		return strings.Join(fields[len(fields)-4:], " ")
	}
	return s
}

func formatTopCounts(m map[string]int, limit int) string {
	type kv struct {
		k string
		v int
	}
	items := make([]kv, 0, len(m))
	for k, v := range m {
		items = append(items, kv{k, v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].v != items[j].v {
			return items[i].v > items[j].v
		}
		return items[i].k < items[j].k
	})
	if len(items) > limit {
		items = items[:limit]
	}
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = fmt.Sprintf("%s (%d)", it.k, it.v)
	}
	return strings.Join(parts, ", ")
}
