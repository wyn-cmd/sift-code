package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

type searchsploitLookupTool struct{ h scannerHost }

func newSearchsploitLookupTool(h scannerHost) *searchsploitLookupTool {
	return &searchsploitLookupTool{h: h}
}

func (t *searchsploitLookupTool) Name() string { return "searchsploit_lookup" }
func (t *searchsploitLookupTool) Description() string {
	return "Search the local Exploit-DB index offline via searchsploit (read-only, no network, no shell). Query by product/version string, CVE ID, or Exploit-DB numeric ID to find known public exploits, shellcodes, and papers."
}
func (t *searchsploitLookupTool) ReadOnly() bool { return true }
func (t *searchsploitLookupTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "query": { "type": "string", "description": "Search terms (e.g. 'Apache 2.4.49' or 'OpenSSH 7.7'). Required unless cve or edb_id is set." },
    "cve": { "type": "string", "description": "CVE identifier such as CVE-2021-41773." },
    "edb_id": { "type": "integer", "description": "Exploit-DB numeric ID to inspect its local path and metadata." },
    "exact": { "type": "boolean", "description": "Require exact title term matching (-e)." },
    "strict": { "type": "boolean", "description": "Enable strict version matching (-s)." },
    "max_results": { "type": "integer", "description": "Maximum entries to list (default 25, max 100)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 30, max 120)." }
  }
}`)
}

type searchsploitArgs struct {
	Query      string `json:"query"`
	CVE        string `json:"cve"`
	EdbID      int    `json:"edb_id"`
	Exact      bool   `json:"exact"`
	Strict     bool   `json:"strict"`
	MaxResults int    `json:"max_results"`
	TimeoutSec int    `json:"timeout_sec"`
}

type searchsploitOutput struct {
	Exploits   []searchsploitEntry `json:"RESULTS_EXPLOIT"`
	Shellcodes []searchsploitEntry `json:"RESULTS_SHELLCODE"`
	Papers     []searchsploitEntry `json:"RESULTS_PAPERS"`
}

type searchsploitEntry struct {
	Title    string `json:"Title"`
	EDBID    string `json:"EDB-ID"`
	Date     string `json:"Date_Published"`
	Type     string `json:"Type"`
	Platform string `json:"Platform"`
	Path     string `json:"Path"`
}

func (t *searchsploitLookupTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a searchsploitArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("searchsploit_lookup: invalid args: %w", err)
	}
	argv, label, err := buildSearchsploitArgs(a)
	if err != nil {
		return "", fmt.Errorf("searchsploit_lookup: %w", err)
	}
	res, err := t.h.run(ctx, "searchsploit", argv, nil, clampTimeout(a.TimeoutSec, 30, 120))
	if err != nil {
		return "", fmt.Errorf("searchsploit_lookup: %w", err)
	}
	if res.exitCode != 0 && len(res.stdout) == 0 {
		return "", fmt.Errorf("searchsploit_lookup: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr))
	}
	var out searchsploitOutput
	if err := json.Unmarshal(res.stdout, &out); err != nil {
		return "", fmt.Errorf("searchsploit_lookup: %w (invalid JSON): %s", ErrScannerOutput, stderrTail(res.stderr))
	}
	return capRender(renderSearchsploit(label, out, clampCount(a.MaxResults, 25, 100))), nil
}

func buildSearchsploitArgs(a searchsploitArgs) ([]string, string, error) {
	query := strings.TrimSpace(a.Query)
	cve := strings.ToUpper(strings.TrimSpace(a.CVE))
	if cve != "" && !cveIDPattern.MatchString(cve) {
		return nil, "", fmt.Errorf("invalid CVE %q (expected CVE-YYYY-NNNN)", a.CVE)
	}
	if a.EdbID < 0 {
		return nil, "", fmt.Errorf("edb_id must be positive")
	}
	if query == "" && cve == "" && a.EdbID == 0 {
		return nil, "", fmt.Errorf("give query, cve, or edb_id")
	}
	argv := []string{"-j"}
	if a.Exact {
		argv = append(argv, "-e")
	}
	if a.Strict {
		argv = append(argv, "-s")
	}
	switch {
	case cve != "":
		return append(argv, "--cve", strings.TrimPrefix(cve, "CVE-")), cve, nil
	case a.EdbID > 0:
		id := strconv.Itoa(a.EdbID)
		return append(argv, id), "EDB-" + id, nil
	default:
		terms := strings.Fields(query)
		return append(argv, terms...), query, nil
	}
}

func renderSearchsploit(label string, out searchsploitOutput, max int) string {
	total := len(out.Exploits) + len(out.Shellcodes) + len(out.Papers)
	var b strings.Builder
	fmt.Fprintf(&b, "searchsploit_lookup (%s): %d matches (exploits=%d, shellcodes=%d, papers=%d)\n",
		label, total, len(out.Exploits), len(out.Shellcodes), len(out.Papers))
	if total == 0 {
		return b.String()
	}
	shown := 0
	writeBucket := func(kind string, entries []searchsploitEntry) {
		for _, e := range entries {
			if shown >= max {
				return
			}
			shown++
			fmt.Fprintf(&b, "- [%s EDB-%s] %s (%s/%s, %s) -> %s\n",
				kind, e.EDBID, oneLine(e.Title, 120), e.Type, e.Platform, e.Date, e.Path)
		}
	}
	writeBucket("exploit", out.Exploits)
	writeBucket("shellcode", out.Shellcodes)
	writeBucket("paper", out.Papers)
	if total > shown {
		fmt.Fprintf(&b, "... %d more matches omitted (raise max_results or refine query)\n", total-shown)
	}
	return b.String()
}
