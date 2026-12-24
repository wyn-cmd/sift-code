package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	osintBoardRel     = ".sift/osint/board.json"
	osintInventoryRel = ".sift/osint/inventory.md"
	osintMaxAssets    = 2000
	osintMaxPivots    = 1000
	osintMaxNotes     = 300
)

var (
	osintAssetKinds   = []string{"domain", "subdomain", "ip", "cidr", "asn", "email", "idp", "saas", "url", "person", "org", "cert", "secret", "hash"}
	osintAssetStatus  = []string{"fact", "hypothesis", "unverified", "eliminated"}
	osintPivotResults = []string{"hit", "deadend", "blocked"}
)

type osintAsset struct {
	Kind      string   `json:"kind"`
	Value     string   `json:"value"`
	Status    string   `json:"status"`
	Source    string   `json:"source,omitempty"`
	Evidence  string   `json:"evidence,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	UpdatedAt string   `json:"updated_at"`
}

type osintPivot struct {
	From   string `json:"from"`
	Via    string `json:"via"`
	To     string `json:"to,omitempty"`
	Result string `json:"result"`
	Note   string `json:"note,omitempty"`
	Time   string `json:"time"`
}

type osintBoardNote struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
}

type osintBoardState struct {
	Version int                    `json:"version"`
	Target  string                 `json:"target,omitempty"`
	Assets  map[string]*osintAsset `json:"assets"`
	Pivots  []osintPivot           `json:"pivots"`
	Notes   []osintBoardNote       `json:"notes"`
}

type osintBoardTool struct {
	root string
	now  func() time.Time
}

func newOsintBoardTool(root string) *osintBoardTool {
	return &osintBoardTool{root: root, now: time.Now}
}

func (*osintBoardTool) Name() string   { return "osint_board" }
func (*osintBoardTool) ReadOnly() bool { return false }
func (*osintBoardTool) Description() string {
	return "Persistent local OSINT asset and pivot board stored at .sift/osint/board.json (offline, no network). Actions: add_asset (upsert a domain/subdomain/ip/cidr/asn/email/idp/saas/url/person/org/cert/secret/hash with status fact|hypothesis|unverified|eliminated, source & evidence), add_pivot (record a tried pivot from->via->to with hit|deadend|blocked so searches are never repeated), note (record observation/hypothesis/deadend), list (filter assets by kind or status), status (summary counts & recent pivots), export (write a Markdown asset & pivot inventory to .sift/osint/inventory.md)."
}

func (*osintBoardTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["add_asset", "add_pivot", "note", "list", "status", "export"] },
    "target": { "type": "string", "description": "Optional root target/engagement label to record on the board." },
    "kind": { "type": "string", "description": "Asset kind (domain, subdomain, ip, cidr, asn, email, idp, saas, url, person, org, cert, secret, hash) or note kind." },
    "value": { "type": "string", "description": "Asset value for add_asset." },
    "status": { "type": "string", "enum": ["fact", "hypothesis", "unverified", "eliminated"], "description": "Confidence/verification status for add_asset or filter for list." },
    "source": { "type": "string", "description": "Where the asset was observed (e.g. crt.sh, rdap, net_probe dns)." },
    "evidence": { "type": "string", "description": "Concise supporting evidence or counterevidence." },
    "tags": { "type": "array", "items": { "type": "string" }, "description": "Optional tags for add_asset." },
    "from": { "type": "string", "description": "Starting seed for add_pivot." },
    "via": { "type": "string", "description": "Tool/source used for add_pivot." },
    "to": { "type": "string", "description": "Resulting asset/clue for add_pivot." },
    "result": { "type": "string", "enum": ["hit", "deadend", "blocked"], "description": "Outcome for add_pivot." },
    "summary": { "type": "string", "description": "Note text for action=note or add_pivot." }
  }
}`)
}

type osintBoardArgs struct {
	Action   string   `json:"action"`
	Target   string   `json:"target"`
	Kind     string   `json:"kind"`
	Value    string   `json:"value"`
	Status   string   `json:"status"`
	Source   string   `json:"source"`
	Evidence string   `json:"evidence"`
	Tags     []string `json:"tags"`
	From     string   `json:"from"`
	Via      string   `json:"via"`
	To       string   `json:"to"`
	Result   string   `json:"result"`
	Summary  string   `json:"summary"`
}

func (t *osintBoardTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	var a osintBoardArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("osint_board: invalid args: %w", err)
	}
	st, err := t.load()
	if err != nil {
		return "", fmt.Errorf("osint_board: %w", err)
	}
	if tgt := oneLine(a.Target, 120); tgt != "" {
		st.Target = tgt
	}
	ts := t.now().UTC().Format(time.RFC3339)
	switch a.Action {
	case "add_asset":
		kind := strings.ToLower(strings.TrimSpace(a.Kind))
		if !slices.Contains(osintAssetKinds, kind) {
			return "", fmt.Errorf("osint_board: kind must be one of %s", strings.Join(osintAssetKinds, ", "))
		}
		val := oneLine(a.Value, 240)
		if val == "" {
			return "", fmt.Errorf("osint_board: add_asset requires value")
		}
		status := strings.ToLower(strings.TrimSpace(a.Status))
		if status == "" {
			status = "unverified"
		}
		if !slices.Contains(osintAssetStatus, status) {
			return "", fmt.Errorf("osint_board: status must be one of %s", strings.Join(osintAssetStatus, ", "))
		}
		key := kind + "\x00" + strings.ToLower(val)
		if _, exists := st.Assets[key]; !exists && len(st.Assets) >= osintMaxAssets {
			return "", fmt.Errorf("osint_board: asset limit (%d) reached", osintMaxAssets)
		}
		st.Assets[key] = &osintAsset{
			Kind:      kind,
			Value:     val,
			Status:    status,
			Source:    oneLine(a.Source, 120),
			Evidence:  oneLine(a.Evidence, 240),
			Tags:      cleanTags(a.Tags),
			UpdatedAt: ts,
		}
		if err := t.save(st); err != nil {
			return "", fmt.Errorf("osint_board: %w", err)
		}
		return fmt.Sprintf("osint_board: saved %s %s (%s). Total assets: %d.\n", kind, val, status, len(st.Assets)), nil

	case "add_pivot":
		from, via := oneLine(a.From, 160), oneLine(a.Via, 120)
		if from == "" || via == "" {
			return "", fmt.Errorf("osint_board: add_pivot requires from and via")
		}
		res := strings.ToLower(strings.TrimSpace(a.Result))
		if !slices.Contains(osintPivotResults, res) {
			return "", fmt.Errorf("osint_board: result must be one of %s", strings.Join(osintPivotResults, ", "))
		}
		if len(st.Pivots) >= osintMaxPivots {
			st.Pivots = st.Pivots[1:]
		}
		st.Pivots = append(st.Pivots, osintPivot{
			From:   from,
			Via:    via,
			To:     oneLine(a.To, 160),
			Result: res,
			Note:   oneLine(a.Summary, 200),
			Time:   ts,
		})
		if err := t.save(st); err != nil {
			return "", fmt.Errorf("osint_board: %w", err)
		}
		return fmt.Sprintf("osint_board: recorded pivot %s -> %s (%s). Total pivots: %d.\n", from, via, res, len(st.Pivots)), nil

	case "note":
		summary := oneLine(a.Summary, 400)
		if summary == "" {
			return "", fmt.Errorf("osint_board: note requires summary")
		}
		kind := oneLine(a.Kind, 32)
		if kind == "" {
			kind = "observation"
		}
		if len(st.Notes) >= osintMaxNotes {
			st.Notes = st.Notes[1:]
		}
		st.Notes = append(st.Notes, osintBoardNote{Time: ts, Kind: kind, Summary: summary})
		if err := t.save(st); err != nil {
			return "", fmt.Errorf("osint_board: %w", err)
		}
		return fmt.Sprintf("osint_board: recorded %s note. Total notes: %d.\n", kind, len(st.Notes)), nil

	case "list":
		return renderOsintAssets(st, strings.ToLower(strings.TrimSpace(a.Kind)), strings.ToLower(strings.TrimSpace(a.Status))), nil

	case "status":
		return renderOsintStatus(st), nil

	case "export":
		md := renderOsintMarkdown(st)
		full := filepath.Join(t.root, osintInventoryRel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return "", fmt.Errorf("osint_board: %w", err)
		}
		if err := os.WriteFile(full, []byte(md), 0o600); err != nil {
			return "", fmt.Errorf("osint_board: %w", err)
		}
		return fmt.Sprintf("osint_board: exported %d assets, %d pivots, %d notes to %s\n",
			len(st.Assets), len(st.Pivots), len(st.Notes), osintInventoryRel), nil

	default:
		return "", fmt.Errorf("osint_board: unknown action %q", a.Action)
	}
}

func (t *osintBoardTool) load() (*osintBoardState, error) {
	full := filepath.Join(t.root, osintBoardRel)
	data, err := os.ReadFile(full)
	if os.IsNotExist(err) {
		return &osintBoardState{Version: 1, Assets: make(map[string]*osintAsset)}, nil
	}
	if err != nil {
		return nil, err
	}
	var st osintBoardState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	if st.Assets == nil {
		st.Assets = make(map[string]*osintAsset)
	}
	if st.Version == 0 {
		st.Version = 1
	}
	return &st, nil
}

func (t *osintBoardTool) save(st *osintBoardState) error {
	full := filepath.Join(t.root, osintBoardRel)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(full, data, 0o600)
}

func cleanTags(in []string) []string {
	var out []string
	for _, t := range in {
		if c := oneLine(t, 32); c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
		if len(out) >= 12 {
			break
		}
	}
	return out
}

func sortedOsintAssets(st *osintBoardState) []*osintAsset {
	out := make([]*osintAsset, 0, len(st.Assets))
	for _, a := range st.Assets {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return strings.ToLower(out[i].Value) < strings.ToLower(out[j].Value)
	})
	return out
}

func renderOsintAssets(st *osintBoardState, kindFilter, statusFilter string) string {
	assets := sortedOsintAssets(st)
	var b strings.Builder
	matched := 0
	for _, a := range assets {
		if kindFilter != "" && a.Kind != kindFilter {
			continue
		}
		if statusFilter != "" && a.Status != statusFilter {
			continue
		}
		matched++
		fmt.Fprintf(&b, "- [%s] %s: %s", a.Status, a.Kind, a.Value)
		if a.Source != "" {
			fmt.Fprintf(&b, " (source: %s)", a.Source)
		}
		if a.Evidence != "" {
			fmt.Fprintf(&b, " — %s", a.Evidence)
		}
		b.WriteByte('\n')
	}
	if matched == 0 {
		return "osint_board: no matching assets.\n"
	}
	return capRender(fmt.Sprintf("osint_board assets (%d shown of %d):\n%s", matched, len(st.Assets), b.String()))
}

func renderOsintStatus(st *osintBoardState) string {
	byKind := make(map[string]int)
	byStatus := make(map[string]int)
	for _, a := range st.Assets {
		byKind[a.Kind]++
		byStatus[a.Status]++
	}
	var b strings.Builder
	b.WriteString("osint_board status")
	if st.Target != "" {
		fmt.Fprintf(&b, " (%s)", st.Target)
	}
	fmt.Fprintf(&b, ": %d assets, %d pivots, %d notes\n", len(st.Assets), len(st.Pivots), len(st.Notes))
	if len(byStatus) > 0 {
		b.WriteString("  by status:")
		for _, s := range osintAssetStatus {
			if c := byStatus[s]; c > 0 {
				fmt.Fprintf(&b, " %s=%d", s, c)
			}
		}
		b.WriteByte('\n')
	}
	if len(byKind) > 0 {
		b.WriteString("  by kind:")
		for _, kv := range topKeyCounts(byKind, 14) {
			fmt.Fprintf(&b, " %s=%d", kv.key, kv.count)
		}
		b.WriteByte('\n')
	}
	if len(st.Pivots) > 0 {
		start := len(st.Pivots) - 8
		if start < 0 {
			start = 0
		}
		b.WriteString("  recent pivots:\n")
		for _, p := range st.Pivots[start:] {
			fmt.Fprintf(&b, "    %s -> %s -> %s [%s]\n", p.From, p.Via, orNone(p.To), p.Result)
		}
	}
	return b.String()
}

func renderOsintMarkdown(st *osintBoardState) string {
	var b strings.Builder
	b.WriteString("# OSINT Inventory\n\n")
	if st.Target != "" {
		fmt.Fprintf(&b, "**Target:** %s\n\n", st.Target)
	}
	b.WriteString("## Assets\n\n| Kind | Asset | Status | Source | Evidence |\n| --- | --- | --- | --- | --- |\n")
	for _, a := range sortedOsintAssets(st) {
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n",
			a.Kind, strings.ReplaceAll(a.Value, "|", "\\|"), a.Status,
			strings.ReplaceAll(a.Source, "|", "\\|"), strings.ReplaceAll(a.Evidence, "|", "\\|"))
	}
	if len(st.Pivots) > 0 {
		b.WriteString("\n## Pivot Trail\n\n| Time | From | Via | To | Result | Note |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, p := range st.Pivots {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				p.Time, strings.ReplaceAll(p.From, "|", "\\|"), strings.ReplaceAll(p.Via, "|", "\\|"),
				strings.ReplaceAll(p.To, "|", "\\|"), p.Result, strings.ReplaceAll(p.Note, "|", "\\|"))
		}
	}
	if len(st.Notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, n := range st.Notes {
			fmt.Fprintf(&b, "- **[%s]** (%s) %s\n", n.Kind, n.Time, n.Summary)
		}
	}
	return b.String()
}
