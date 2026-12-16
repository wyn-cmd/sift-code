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

type zeekPcapTool struct{ h scannerHost }

func newZeekPcapTool(h scannerHost) *zeekPcapTool { return &zeekPcapTool{h: h} }

func (t *zeekPcapTool) Name() string { return "zeek_pcap" }
func (t *zeekPcapTool) Description() string {
	return "Run Zeek offline over a workspace .pcap/.pcapng (read-only -r, no live capture, no network, no shell, no custom scripts) and summarise its logs: connections (protocols, services, states, top talkers by bytes), DNS (top and longest queries, NXDOMAIN), HTTP, TLS server names, notices, weird events and file types. Use it for behaviour over a whole capture; use suricata_pcap for signature alerts and tshark_inspect for packet detail."
}
func (t *zeekPcapTool) ReadOnly() bool { return true }
func (t *zeekPcapTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative .pcap or .pcapng file." },
    "max_findings": { "type": "integer", "description": "Rows to list per section (default 10, max 50)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 300, max 900)." }
  }
}`)
}

func (t *zeekPcapTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string `json:"path"`
		MaxFindings int    `json:"max_findings"`
		TimeoutSec  int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("zeek_pcap: invalid args: %w", err)
	}
	if strings.TrimSpace(args.Path) == "" {
		return "", fmt.Errorf("zeek_pcap: path: %w", orMissing(nil))
	}
	target, err := t.h.confine(args.Path, "")
	if err != nil {
		return "", fmt.Errorf("zeek_pcap: %w", err)
	}
	state, spec, cleanup, err := t.h.stateDir("sift-zeek-")
	if err != nil {
		return "", fmt.Errorf("zeek_pcap: %w", err)
	}
	defer cleanup()
	spec.Network = false
	argv := []string{"-C", "-r", target, "LogAscii::use_json=T", "Log::default_logdir=" + state}
	res, err := t.h.runUnder(ctx, spec, "zeek", argv, nil, clampTimeout(args.TimeoutSec, 300, 900))
	if err != nil {
		return "", fmt.Errorf("zeek_pcap: %w", err)
	}
	if res.exitCode != 0 {
		return "", fmt.Errorf("zeek_pcap: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr+"\n"+string(res.stdout)))
	}
	logs, err := readZeekLogs(state)
	if err != nil {
		return "", fmt.Errorf("zeek_pcap: %w: %v", ErrScannerOutput, err)
	}
	return capRender(renderZeek(logs, clampCount(args.MaxFindings, 10, 50))), nil
}

var zeekLogNames = []string{"conn", "dns", "http", "ssl", "notice", "weird", "files"}

type zeekRecord map[string]any

func readZeekLogs(dir string) (map[string][]zeekRecord, error) {
	out := map[string][]zeekRecord{}
	for _, name := range zeekLogNames {
		body, err := os.ReadFile(filepath.Join(dir, name+".log"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(body))
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for n := 1; sc.Scan(); n++ {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var rec zeekRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				return nil, fmt.Errorf("%s.log line %d: %w", name, n, err)
			}
			out[name] = append(out[name], rec)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r zeekRecord) str(k string) string  { v, _ := r[k].(string); return v }
func (r zeekRecord) num(k string) float64 { v, _ := r[k].(float64); return v }

func renderZeek(logs map[string][]zeekRecord, n int) string {
	var b strings.Builder
	var sizes []string
	for _, name := range zeekLogNames {
		sizes = append(sizes, fmt.Sprintf("%s=%d", name, len(logs[name])))
	}
	fmt.Fprintf(&b, "zeek_pcap: records %s\n", strings.Join(sizes, " "))
	renderZeekConn(&b, logs["conn"], n)
	renderZeekDNS(&b, logs["dns"], n)
	renderZeekHTTP(&b, logs["http"], n)
	counts(&b, "tls server names", logs["ssl"], n, func(r zeekRecord) string { return r.str("server_name") })
	counts(&b, "notices", logs["notice"], n, func(r zeekRecord) string { return strings.TrimSpace(r.str("note") + " " + r.str("msg")) })
	counts(&b, "weird events", logs["weird"], n, func(r zeekRecord) string { return r.str("name") })
	counts(&b, "file types", logs["files"], n, func(r zeekRecord) string { return r.str("mime_type") })
	return b.String()
}

// counts lists the n most frequent non-empty keys of one log.
func counts(b *strings.Builder, label string, recs []zeekRecord, n int, key func(zeekRecord) string) {
	m := map[string]int{}
	for _, r := range recs {
		if k := key(r); k != "" {
			m[k]++
		}
	}
	writeTop(b, label, m, n)
}

func renderZeekConn(b *strings.Builder, recs []zeekRecord, n int) {
	if len(recs) == 0 {
		return
	}
	protos, services, states := map[string]int{}, map[string]int{}, map[string]int{}
	type talker struct {
		bytes float64
		conns int
	}
	talkers := map[string]*talker{}
	for _, r := range recs {
		protos[r.str("proto")]++
		svc := r.str("service")
		if svc == "" {
			svc = "(none)"
		}
		services[svc]++
		states[r.str("conn_state")]++
		key := fmt.Sprintf("%s -> %s:%d/%s", r.str("id.orig_h"), r.str("id.resp_h"), int(r.num("id.resp_p")), r.str("proto"))
		if talkers[key] == nil {
			talkers[key] = &talker{}
		}
		talkers[key].bytes += r.num("orig_ip_bytes") + r.num("resp_ip_bytes")
		talkers[key].conns++
	}
	fmt.Fprintf(b, "connections: %d; protocols %s; services %s; states %s\n", len(recs), countLine(protos), countLine(services), countLine(states))
	keys := make([]string, 0, len(talkers))
	for k := range talkers {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if talkers[keys[i]].bytes != talkers[keys[j]].bytes {
			return talkers[keys[i]].bytes > talkers[keys[j]].bytes
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	fmt.Fprintf(b, "top talkers by bytes (%d distinct):\n", len(talkers))
	for _, k := range keys {
		fmt.Fprintf(b, "  %s %.0f bytes in %d connections\n", k, talkers[k].bytes, talkers[k].conns)
	}
}

func renderZeekDNS(b *strings.Builder, recs []zeekRecord, n int) {
	if len(recs) == 0 {
		return
	}
	queries := map[string]int{}
	nx := 0
	for _, r := range recs {
		if q := r.str("query"); q != "" {
			queries[q]++
		}
		if r.str("rcode_name") == "NXDOMAIN" {
			nx++
		}
	}
	fmt.Fprintf(b, "dns: %d records, %d NXDOMAIN\n", len(recs), nx)
	writeTop(b, "dns queries", queries, n)
	names := make([]string, 0, len(queries))
	for q := range queries {
		names = append(names, q)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	if len(names) > 3 {
		names = names[:3]
	}
	fmt.Fprintf(b, "longest dns names: %s\n", oneLine(strings.Join(names, ", "), 300))
}

func renderZeekHTTP(b *strings.Builder, recs []zeekRecord, n int) {
	if len(recs) == 0 {
		return
	}
	counts(b, "http requests", recs, n, func(r zeekRecord) string {
		return strings.TrimSpace(r.str("method") + " " + r.str("host") + r.str("uri"))
	})
	counts(b, "http user agents", recs, 3, func(r zeekRecord) string { return r.str("user_agent") })
	counts(b, "http status codes", recs, n, func(r zeekRecord) string {
		if c := r.num("status_code"); c > 0 {
			return fmt.Sprint(int(c))
		}
		return ""
	})
}
