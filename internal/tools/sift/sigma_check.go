package sift

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type sigmaCheckTool struct{ root string }

// sigmaDoc is one YAML document of a rule file, or the file that could not be read.
type sigmaDoc struct {
	rel        string
	rule       sigmaRule
	unreadable error
}

func newSigmaCheckTool(root string) *sigmaCheckTool { return &sigmaCheckTool{root: root} }

const (
	sigmaMaxRules  = 200
	sigmaMaxEvents = 200000
)

func (t *sigmaCheckTool) Name() string { return "sigma_check" }
func (t *sigmaCheckTool) Description() string {
	return "Validate Sigma detection rules (.yml) against the Sigma specification: required fields, status and level values, ATT&CK tag format, field modifiers, and that the condition only names search identifiers the rule defines. With events, also run each rule over a workspace log (JSON lines, a JSON array, or plain text lines matched as message) and list the matching lines, so a rule can be tested before it is deployed. Local and offline. Legacy aggregations after | (count, min, max, avg, sum, with by and a timeframe), the legacy near condition, and Sigma correlation rules (event_count, value_count, value_sum, value_avg, temporal, temporal_ordered, with group-by, aliases and timespan; rules in one file separated by ---, with action: global and reset collections) are tested too. Timed tests need a parseable timestamp on the events; without one the rule is reported as not tested."
}
func (t *sigmaCheckTool) ReadOnly() bool { return true }
func (t *sigmaCheckTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["rules"],
  "properties": {
    "rules": { "type": "string", "description": "Workspace-relative Sigma rule file or folder of .yml/.yaml rules." },
    "events": { "type": "string", "description": "Optional workspace-relative log file to test the rules against." },
    "max_hits": { "type": "integer", "description": "Matching lines to list per rule (default 10, max 100)." }
  }
}`)
}

func (t *sigmaCheckTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Rules   string `json:"rules"`
		Events  string `json:"events"`
		MaxHits int    `json:"max_hits"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("sigma_check: invalid args: %w", err)
	}
	host := scannerHost{root: t.root}
	rulesRel, err := host.confine(args.Rules, "")
	if err != nil || strings.TrimSpace(args.Rules) == "" {
		return "", fmt.Errorf("sigma_check: rules: %w", orMissing(err))
	}
	files, err := sigmaFiles(filepath.Join(t.root, rulesRel))
	if err != nil {
		return "", fmt.Errorf("sigma_check: %w", err)
	}
	var events []sigmaEvent
	var lines []int
	if strings.TrimSpace(args.Events) != "" {
		evRel, err := host.confine(args.Events, "")
		if err != nil {
			return "", fmt.Errorf("sigma_check: events: %w", err)
		}
		if events, lines, err = loadSigmaEvents(ctx, filepath.Join(t.root, evRel)); err != nil {
			return "", fmt.Errorf("sigma_check: events: %w", err)
		}
	}
	var b strings.Builder
	var docs []sigmaDoc
	for _, f := range files {
		rel, _ := filepath.Rel(t.root, f)
		doc, err := os.ReadFile(f)
		if err != nil {
			docs = append(docs, sigmaDoc{rel: filepath.ToSlash(rel), unreadable: err})
			continue
		}
		for _, r := range parseSigmaDocs(doc) {
			docs = append(docs, sigmaDoc{rel: filepath.ToSlash(rel), rule: r})
		}
	}
	all := make([]*sigmaRule, len(docs))
	for i := range docs {
		all[i] = &docs[i].rule
	}
	resolveCorrelations(all)
	valid := 0
	for _, d := range docs {
		if d.unreadable != nil {
			fmt.Fprintf(&b, "- %s: unreadable: %v\n", d.rel, d.unreadable)
			continue
		}
		if len(d.rule.problems) == 0 {
			valid++
		}
		renderSigmaRule(&b, d.rel, d.rule, events, lines, clampCount(args.MaxHits, 10, 100))
	}
	head := fmt.Sprintf("sigma_check: %d rules, %d valid", len(docs), valid)
	if events != nil {
		head += fmt.Sprintf(", tested against %d events", len(events))
	}
	return capRender(head + "\n" + b.String()), nil
}

func orMissing(err error) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("a rule file or folder is required")
}

func sigmaFiles(start string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := strings.ToLower(filepath.Ext(p))
		if !d.IsDir() && (ext == ".yml" || ext == ".yaml") && len(out) < sigmaMaxRules {
			out = append(out, p)
		}
		return nil
	})
	if err == nil && len(out) == 0 {
		err = fmt.Errorf("no .yml or .yaml rules under the path")
	}
	return out, err
}

// loadSigmaEvents reads JSON lines, a JSON array, or plain text lines (as message).
func loadSigmaEvents(ctx context.Context, path string) ([]sigmaEvent, []int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	trimmed := strings.TrimSpace(string(b))
	if strings.HasPrefix(trimmed, "[") {
		var arr []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
			evs, idx := make([]sigmaEvent, 0, len(arr)), make([]int, 0, len(arr))
			for i, m := range arr {
				evs, idx = append(evs, m), append(idx, i+1)
			}
			return evs, idx, nil
		}
	}
	var evs []sigmaEvent
	var idx []int
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for n := 1; sc.Scan() && len(evs) < sigmaMaxEvents; n++ {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			m = map[string]any{"message": line}
		}
		evs, idx = append(evs, m), append(idx, n)
	}
	return evs, idx, nil
}

func renderSigmaRule(b *strings.Builder, rel string, r sigmaRule, events []sigmaEvent, lines []int, maxHits int) {
	state := "valid"
	if len(r.problems) > 0 {
		state = "INVALID"
	}
	fmt.Fprintf(b, "- %s: %s", rel, state)
	if r.title != "" {
		fmt.Fprintf(b, " (%s", oneLine(r.title, 100))
		if r.level != "" {
			fmt.Fprintf(b, ", level %s", r.level)
		}
		b.WriteString(")")
	}
	b.WriteString("\n")
	for _, p := range r.problems {
		fmt.Fprintf(b, "    problem: %s\n", p)
	}
	for _, w := range r.warnings {
		fmt.Fprintf(b, "    warning: %s\n", w)
	}
	if events == nil || len(r.problems) > 0 {
		return
	}
	hits, detail, note := testSigmaRule(r, events, lines)
	if note != "" {
		fmt.Fprintf(b, "    not tested: %s\n", note)
		return
	}
	fmt.Fprintf(b, "    matched %d of %d events%s", len(hits), len(events), detail)
	if len(hits) > 0 {
		shown := hits[:min(len(hits), maxHits)]
		parts := make([]string, len(shown))
		for i, h := range shown {
			parts[i] = fmt.Sprint(h)
		}
		fmt.Fprintf(b, "; lines %s", strings.Join(parts, ", "))
		if len(hits) > maxHits {
			b.WriteString(", ...")
		}
	}
	b.WriteString("\n")
}

// testSigmaRule runs one valid rule over the events. A non-empty note says why it could not be tested.
func testSigmaRule(r sigmaRule, events []sigmaEvent, lines []int) (hits []int, detail, note string) {
	if r.corr != nil {
		hits, groups, note := r.corr.hits(events, lines)
		return hits, fmt.Sprintf(" (%s: %d groups triggered)", r.corr, groups), note
	}
	for _, s := range r.searches {
		if s.untestable != "" {
			return nil, "", "the " + s.untestable + " modifier needs a backend conversion"
		}
	}
	var matched []int
	for i, e := range events {
		if r.condition.eval(r.searches, e) {
			hits = append(hits, lines[i])
			matched = append(matched, i)
		}
	}
	switch {
	case r.agg != nil:
		var groups int
		if hits, groups, note = r.agg.aggregateHits(matched, events, lines); note == "" {
			detail = fmt.Sprintf(" (%s: %d groups triggered)", r.agg, groups)
		}
	case r.near != nil:
		hits, note = r.near.hits(&r, matched, events, lines)
		detail = fmt.Sprintf(" (%s)", r.near)
	}
	return hits, detail, note
}
