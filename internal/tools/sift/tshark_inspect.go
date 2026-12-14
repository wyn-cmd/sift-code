package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var tsharkField = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,79}$`)

// tsharkModes maps each mode to its fixed argv tail; "packets" and "fields" take caller input.
var tsharkModes = map[string][]string{
	"protocols":     {"-q", "-z", "io,phs"},
	"conversations": {"-q", "-z", "conv,tcp", "-z", "conv,udp"},
	"endpoints":     {"-q", "-z", "endpoints,ip"},
	"http":          {"-Y", "http.request", "-T", "fields", "-E", "header=y", "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst", "-e", "http.host", "-e", "http.request.method", "-e", "http.request.uri", "-e", "http.user_agent"},
	"dns":           {"-Y", "dns", "-T", "fields", "-E", "header=y", "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst", "-e", "dns.flags.response", "-e", "dns.qry.name", "-e", "dns.qry.type", "-e", "dns.flags.rcode"},
	"tls_sni":       {"-Y", "tls.handshake.type == 1", "-T", "fields", "-E", "header=y", "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tls.handshake.extensions_server_name"},
}

type tsharkInspectTool struct{ h scannerHost }

func newTsharkInspectTool(h scannerHost) *tsharkInspectTool { return &tsharkInspectTool{h: h} }

func (t *tsharkInspectTool) Name() string { return "tshark_inspect" }
func (t *tsharkInspectTool) Description() string {
	return "Dissect a workspace .pcap/.pcapng with tshark (read-only -r, name resolution off, no live capture, no shell, personal Lua plugins & preferences not loaded). Modes: protocols (hierarchy), conversations, endpoints, http (requests), dns, tls_sni, packets (one-line summaries, optional display_filter), fields (custom -e fields with display_filter). Use after pcap_inspect when payload/TLS/HTTP detail is needed."
}
func (t *tsharkInspectTool) ReadOnly() bool { return true }
func (t *tsharkInspectTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path", "mode"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative .pcap or .pcapng file." },
    "mode": { "type": "string", "enum": ["protocols", "conversations", "endpoints", "http", "dns", "tls_sni", "packets", "fields"] },
    "display_filter": { "type": "string", "description": "Wireshark display filter for packets/fields modes, e.g. 'ip.addr == 10.0.0.5 && tcp.port == 443'." },
    "fields": { "type": "array", "items": { "type": "string" }, "description": "Field names for fields mode, e.g. ['ip.src','tcp.dstport'] (max 16)." },
    "max_lines": { "type": "integer", "description": "Output rows to list for row modes (default 200, max 2000)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 120, max 600)." }
  }
}`)
}

func (t *tsharkInspectTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path          string   `json:"path"`
		Mode          string   `json:"mode"`
		DisplayFilter string   `json:"display_filter"`
		Fields        []string `json:"fields"`
		MaxLines      int      `json:"max_lines"`
		TimeoutSec    int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("tshark_inspect: invalid args: %w", err)
	}
	argv, err := t.argv(args.Path, args.Mode, args.DisplayFilter, args.Fields)
	if err != nil {
		return "", fmt.Errorf("tshark_inspect: %w", err)
	}
	home, err := os.MkdirTemp("", "sift-tshark-")
	if err != nil {
		return "", fmt.Errorf("tshark_inspect: %w", err)
	}
	defer os.RemoveAll(home)
	res, err := t.h.run(ctx, "tshark", argv, tsharkIsolatedEnv(home), clampTimeout(args.TimeoutSec, 120, 600))
	if err != nil {
		return "", fmt.Errorf("tshark_inspect: %w", err)
	}
	if res.exitCode != 0 {
		return "", fmt.Errorf("tshark_inspect: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr))
	}
	return capRender(renderTshark(args.Mode, string(res.stdout), clampCount(args.MaxLines, 200, 2000), res.truncated)), nil
}

func (t *tsharkInspectTool) argv(path, mode, filter string, fields []string) ([]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("path is required")
	}
	file, err := t.h.confine(path, "")
	if err != nil {
		return nil, err
	}
	argv := []string{"-n", "-r", file}
	if fixed, ok := tsharkModes[mode]; ok {
		if filter != "" || len(fields) > 0 {
			return nil, fmt.Errorf("mode %q takes no display_filter or fields; use packets or fields mode", mode)
		}
		return append(argv, fixed...), nil
	}
	if err := checkDisplayFilter(filter); err != nil {
		return nil, err
	}
	switch mode {
	case "packets":
		if len(fields) > 0 {
			return nil, fmt.Errorf("packets mode takes no fields; use fields mode")
		}
	case "fields":
		if len(fields) == 0 || len(fields) > 16 {
			return nil, fmt.Errorf("fields mode needs 1-16 fields")
		}
		argv = append(argv, "-T", "fields", "-E", "header=y")
		for _, f := range fields {
			if !tsharkField.MatchString(f) {
				return nil, fmt.Errorf("field %q is not a Wireshark field name", f)
			}
			argv = append(argv, "-e", f)
		}
	default:
		return nil, fmt.Errorf("mode %q: want protocols, conversations, endpoints, http, dns, tls_sni, packets or fields", mode)
	}
	if filter != "" {
		argv = append(argv, "-Y", filter)
	}
	return argv, nil
}

// tsharkIsolatedEnv points every personal Wireshark location at an empty
// directory: tshark otherwise runs the user's Lua plugins & init.lua, code the
// capture under analysis can steer, and WIRESHARK_CONFIG_DIR alone misses plugins.
func tsharkIsolatedEnv(home string) []string {
	return []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "XDG_DATA_HOME=" + home, "WIRESHARK_CONFIG_DIR=" + home, "APPDATA=" + home}
}

func checkDisplayFilter(f string) error {
	if len(f) > 512 {
		return fmt.Errorf("display_filter longer than 512 bytes")
	}
	for _, r := range f {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("display_filter contains a control character")
		}
	}
	return nil
}

func renderTshark(mode, out string, max int, truncated bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "tshark_inspect (%s):\n", mode)
	if mode == "protocols" || mode == "conversations" || mode == "endpoints" {
		b.WriteString(out)
		return b.String()
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		b.WriteString("no matching packets\n")
		return b.String()
	}
	for i, l := range lines {
		if i == max {
			fmt.Fprintf(&b, "... %d more rows not listed (raise max_lines or narrow display_filter)\n", len(lines)-max)
			break
		}
		b.WriteString(l)
		b.WriteString("\n")
	}
	if truncated {
		b.WriteString("...[tshark output exceeded 16MB; later rows were not read]...\n")
	}
	return b.String()
}
