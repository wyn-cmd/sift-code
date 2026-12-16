package sift

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type suricataPcapTool struct{ h scannerHost }

func newSuricataPcapTool(h scannerHost) *suricataPcapTool { return &suricataPcapTool{h: h} }

func (t *suricataPcapTool) Name() string { return "suricata_pcap" }
func (t *suricataPcapTool) Description() string {
	return "Run Suricata offline over a workspace .pcap/.pcapng (read-only -r, no live capture, no network, no shell). Returns alerts grouped by signature (severity, sid, count, first and last time, flows) plus the DNS queries, HTTP requests and TLS server names it saw. Pass rules (a workspace .rules file) to detect with your own signatures; without it only Suricata's configured rule files load, which may be none. Use pcap_inspect or tshark_inspect for packet-level detail."
}
func (t *suricataPcapTool) ReadOnly() bool { return true }
func (t *suricataPcapTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative .pcap or .pcapng file." },
    "rules": { "type": "string", "description": "Workspace-relative Suricata .rules file, loaded exclusively (-S)." },
    "max_findings": { "type": "integer", "description": "Signatures to list (default 30, max 200)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 300, max 900)." }
  }
}`)
}

type eveEvent struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  int    `json:"dest_port"`
	Proto     string `json:"proto"`
	Alert     struct {
		SignatureID int    `json:"signature_id"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
	DNS struct {
		Type   string `json:"type"`
		RRName string `json:"rrname"`
	} `json:"dns"`
	HTTP struct {
		Hostname string `json:"hostname"`
		URL      string `json:"url"`
		Method   string `json:"http_method"`
	} `json:"http"`
	TLS struct {
		SNI string `json:"sni"`
	} `json:"tls"`
	Stats struct {
		Decoder struct {
			Pkts int `json:"pkts"`
		} `json:"decoder"`
	} `json:"stats"`
}

func (t *suricataPcapTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string `json:"path"`
		Rules       string `json:"rules"`
		MaxFindings int    `json:"max_findings"`
		TimeoutSec  int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("suricata_pcap: invalid args: %w", err)
	}
	if strings.TrimSpace(args.Path) == "" {
		return "", fmt.Errorf("suricata_pcap: path: %w", orMissing(nil))
	}
	target, err := t.h.confine(args.Path, "")
	if err != nil {
		return "", fmt.Errorf("suricata_pcap: %w", err)
	}
	argv := []string{"-r", target, "-k", "none", "--runmode", "single"}
	if strings.TrimSpace(args.Rules) != "" {
		rules, err := t.h.confine(args.Rules, "")
		if err != nil {
			return "", fmt.Errorf("suricata_pcap: rules: %w", err)
		}
		argv = append(argv, "-S", rules)
	}
	state, spec, cleanup, err := t.h.stateDir("sift-suricata-")
	if err != nil {
		return "", fmt.Errorf("suricata_pcap: %w", err)
	}
	defer cleanup()
	spec.Network = false
	argv = append(argv, "-l", state)
	res, err := t.h.runUnder(ctx, spec, "suricata", argv, nil, clampTimeout(args.TimeoutSec, 300, 900))
	if err != nil {
		return "", fmt.Errorf("suricata_pcap: %w", err)
	}
	body, rerr := os.ReadFile(filepath.Join(state, "eve.json"))
	if rerr != nil || res.exitCode != 0 {
		return "", fmt.Errorf("suricata_pcap: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr+"\n"+string(res.stdout)))
	}
	events, err := parseEve(body)
	if err != nil {
		return "", fmt.Errorf("suricata_pcap: %w: %v", ErrScannerOutput, err)
	}
	pkts := lastDecoderPkts(events)
	if pkts == 0 {
		return "", fmt.Errorf("suricata_pcap: %w: no packets decoded, so %s is not a readable capture", ErrScannerOutput, target)
	}
	return capRender(renderEve(events, pkts, strings.TrimSpace(args.Rules), clampCount(args.MaxFindings, 30, 200))), nil
}

func parseEve(body []byte) ([]eveEvent, error) {
	var out []eveEvent
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e eveEvent
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("eve line %d: %w", n, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// lastDecoderPkts is the packet count of the final stats event, which is cumulative.
func lastDecoderPkts(events []eveEvent) int {
	pkts := 0
	for _, e := range events {
		if e.EventType == "stats" {
			pkts = e.Stats.Decoder.Pkts
		}
	}
	return pkts
}

type eveAlert struct {
	sid, severity int
	msg, category string
	count         int
	first, last   string
	flows         map[string]bool
}

func renderEve(events []eveEvent, pkts int, rules string, max int) string {
	alerts := map[int]*eveAlert{}
	kinds := map[string]int{}
	dns, http, tls := map[string]int{}, map[string]int{}, map[string]int{}
	total := 0
	for _, e := range events {
		if e.EventType != "stats" {
			kinds[e.EventType]++
		}
		switch e.EventType {
		case "alert":
			total++
			a := alerts[e.Alert.SignatureID]
			if a == nil {
				a = &eveAlert{sid: e.Alert.SignatureID, severity: e.Alert.Severity, msg: e.Alert.Signature, category: e.Alert.Category, first: e.Timestamp, last: e.Timestamp, flows: map[string]bool{}}
				alerts[a.sid] = a
			}
			a.count++
			a.first, a.last = minStr(a.first, e.Timestamp), maxStr(a.last, e.Timestamp)
			a.flows[fmt.Sprintf("%s:%d -> %s:%d/%s", e.SrcIP, e.SrcPort, e.DestIP, e.DestPort, strings.ToLower(e.Proto))] = true
		case "dns":
			if e.DNS.Type == "query" && e.DNS.RRName != "" {
				dns[e.DNS.RRName]++
			}
		case "http":
			http[strings.TrimSpace(e.HTTP.Method+" "+e.HTTP.Hostname+e.HTTP.URL)]++
		case "tls":
			if e.TLS.SNI != "" {
				tls[e.TLS.SNI]++
			}
		}
	}
	list := make([]*eveAlert, 0, len(alerts))
	for _, a := range alerts {
		list = append(list, a)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].severity != list[j].severity {
			return list[i].severity < list[j].severity
		}
		if list[i].count != list[j].count {
			return list[i].count > list[j].count
		}
		return list[i].sid < list[j].sid
	})
	src := "Suricata's configured rule files"
	if rules != "" {
		src = rules
	}
	var b strings.Builder
	fmt.Fprintf(&b, "suricata_pcap: %d packets decoded, %d alerts from %d signatures (rules: %s); events: %s\n", pkts, total, len(list), src, countLine(kinds))
	for i, a := range list {
		if i == max {
			fmt.Fprintf(&b, "... %d more signatures not listed (raise max_findings)\n", len(list)-max)
			break
		}
		fmt.Fprintf(&b, "- [severity %d] sid %d %s x%d, %s to %s%s\n    flows %s\n", a.severity, a.sid, oneLine(a.msg, 120), a.count, a.first, a.last, categorySuffix(a.category), joinFlows(a.flows))
	}
	writeTop(&b, "dns queries", dns, 10)
	writeTop(&b, "http requests", http, 10)
	writeTop(&b, "tls server names", tls, 10)
	return b.String()
}

func categorySuffix(c string) string {
	if c == "" {
		return ""
	}
	return ", category " + oneLine(c, 60)
}

func joinFlows(m map[string]bool) string {
	flows := make([]string, 0, len(m))
	for f := range m {
		flows = append(flows, f)
	}
	sort.Strings(flows)
	if len(flows) > 3 {
		flows = append(flows[:3], fmt.Sprintf("... (%d flows)", len(m)))
	}
	return strings.Join(flows, "; ")
}

func minStr(a, b string) string {
	if b < a {
		return b
	}
	return a
}

func maxStr(a, b string) string {
	if b > a {
		return b
	}
	return a
}

type countRow struct {
	key string
	n   int
}

func topCounts(m map[string]int, n int) []countRow {
	rows := make([]countRow, 0, len(m))
	for k, v := range m {
		rows = append(rows, countRow{k, v})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].n != rows[j].n {
			return rows[i].n > rows[j].n
		}
		return rows[i].key < rows[j].key
	})
	if len(rows) > n {
		rows = rows[:n]
	}
	return rows
}

func countLine(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(m))
	for _, r := range topCounts(m, len(m)) {
		parts = append(parts, fmt.Sprintf("%s=%d", r.key, r.n))
	}
	return strings.Join(parts, " ")
}

// writeTop lists the n most frequent keys, noting how many more there were.
func writeTop(b *strings.Builder, label string, m map[string]int, n int) {
	if len(m) == 0 {
		return
	}
	fmt.Fprintf(b, "%s (%d distinct):\n", label, len(m))
	for _, r := range topCounts(m, n) {
		fmt.Fprintf(b, "  %s x%d\n", oneLine(r.key, 140), r.n)
	}
}
