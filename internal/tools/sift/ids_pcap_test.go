package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

// fakeIDS installs an executable that records its argv, then runs body with
// FIXDIR set; fixtures are files written into FIXDIR.
func fakeIDS(t *testing.T, name, body string, fixtures map[string]string, code int) (argsFile string) {
	t.Helper()
	dir := testenv.TempDir(t)
	argsFile = filepath.Join(dir, "args")
	for f, content := range fixtures {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := "#!/bin/sh\nFIXDIR=" + dir + "\nprintf '%s\\n' \"$@\" > " + argsFile + "\n" + body + "\nexit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return argsFile
}

const suricataEve = `{"timestamp":"2023-11-14T22:13:20.000000+0000","event_type":"alert","src_ip":"10.0.0.5","src_port":53000,"dest_ip":"10.0.0.53","dest_port":53,"proto":"UDP","alert":{"signature_id":1000002,"signature":"SIFT test dns exfil","category":"","severity":3},"dns":{"query":[{"rrname":"exfil.sift-realbin.example"}]}}
{"timestamp":"2023-11-14T22:13:20.000000+0000","event_type":"dns","src_ip":"10.0.0.5","dest_ip":"10.0.0.53","proto":"UDP","dns":{"type":"query","rrname":"exfil.sift-realbin.example"}}
{"timestamp":"2023-11-14T22:13:21.000000+0000","event_type":"alert","src_ip":"10.0.0.5","src_port":40000,"dest_ip":"192.0.2.80","dest_port":80,"proto":"TCP","alert":{"signature_id":1000001,"signature":"SIFT test http path","category":"Web","severity":1},"http":{"hostname":"sift.example","url":"/sift-path"}}
{"timestamp":"2023-11-14T22:13:22.000000+0000","event_type":"alert","src_ip":"10.0.0.5","src_port":40001,"dest_ip":"192.0.2.80","dest_port":80,"proto":"TCP","alert":{"signature_id":1000001,"signature":"SIFT test http path","category":"Web","severity":1}}
{"timestamp":"2023-11-14T22:13:21.000000+0000","event_type":"http","src_ip":"10.0.0.5","dest_ip":"192.0.2.80","http":{"hostname":"sift.example","url":"/sift-path","http_method":"GET"}}
{"timestamp":"2023-11-14T22:13:23.000000+0000","event_type":"tls","src_ip":"10.0.0.5","dest_ip":"192.0.2.9","tls":{"sni":"example.org"}}
{"timestamp":"2023-11-14T22:13:25.000000+0000","event_type":"stats","stats":{"decoder":{"pkts":2}}}
`

const eveCopy = `while [ $# -gt 0 ]; do if [ "$1" = -l ]; then cp "$FIXDIR/eve.json" "$2/eve.json"; fi; shift; done`

func runSuricata(t *testing.T, root, args string) (string, error) {
	t.Helper()
	return newSuricataPcapTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(args))
}

func TestSuricataPcapGroupsAlertsMostSevereFirst(t *testing.T) {
	root := workspace(t, "cap.pcap", "r/local.rules")
	argsFile := fakeIDS(t, "suricata", eveCopy, map[string]string{"eve.json": suricataEve}, 0)
	out, err := runSuricata(t, root, `{"path":"cap.pcap","rules":"r/local.rules"}`)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(readLines(t, argsFile), " ")
	if !strings.Contains(args, "-r ./cap.pcap -k none --runmode single -S ./r/local.rules -l ") {
		t.Errorf("argv = %q", args)
	}
	for _, want := range []string{
		"2 packets decoded, 3 alerts from 2 signatures (rules: r/local.rules); events: alert=3 dns=1 http=1 tls=1",
		"[severity 1] sid 1000001 SIFT test http path x2, 2023-11-14T22:13:21.000000+0000 to 2023-11-14T22:13:22.000000+0000, category Web",
		"10.0.0.5:40000 -> 192.0.2.80:80/tcp; 10.0.0.5:40001 -> 192.0.2.80:80/tcp",
		"[severity 3] sid 1000002 SIFT test dns exfil x1",
		"dns queries (1 distinct):\n  exfil.sift-realbin.example x1",
		"http requests (1 distinct):\n  GET sift.example/sift-path x1",
		"tls server names (1 distinct):\n  example.org x1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "sid 1000001") > strings.Index(out, "sid 1000002") {
		t.Errorf("severity 1 must list before severity 3:\n%s", out)
	}
}

func TestSuricataPcapWithoutRulesLoadsNoneOfOurs(t *testing.T) {
	root := workspace(t, "cap.pcap")
	argsFile := fakeIDS(t, "suricata", eveCopy, map[string]string{"eve.json": suricataEve}, 0)
	out, err := runSuricata(t, root, `{"path":"cap.pcap","max_findings":1}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(readLines(t, argsFile), " "), "-S") {
		t.Error("no rules argument, so no -S")
	}
	for _, want := range []string{"(rules: Suricata's configured rule files)", "... 1 more signatures not listed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestSuricataPcapNamesEveryFailureCause(t *testing.T) {
	root := workspace(t, "cap.pcap", "r.rules")
	cases := map[string]struct {
		eve  string
		code int
	}{
		"no packets": {"{\"event_type\":\"stats\",\"stats\":{\"decoder\":{\"pkts\":0}}}\n", 0},
		"bad exit":   {suricataEve, 1},
		"bad json":   {"not json\n", 0},
		"no eve":     {"", 0},
	}
	for name, c := range cases {
		body := eveCopy
		if name == "no eve" {
			body = ":"
		}
		fakeIDS(t, "suricata", body, map[string]string{"eve.json": c.eve}, c.code)
		if _, err := runSuricata(t, root, `{"path":"cap.pcap"}`); !errors.Is(err, ErrScannerOutput) {
			t.Errorf("%s: err = %v, want ErrScannerOutput", name, err)
		}
	}
	if _, err := parseEve([]byte("{}\nnope\n")); err == nil {
		t.Error("garbage eve must be refused")
	}
}

func TestSuricataPcapRefusesPathsOutsideTheWorkspace(t *testing.T) {
	root := workspace(t, "cap.pcap")
	for name, args := range map[string]string{
		"nopath": `{}`,
		"escape": `{"path":"../cap.pcap"}`,
		"rules":  `{"path":"cap.pcap","rules":"../x.rules"}`,
		"ghost":  `{"path":"cap.pcap","rules":"missing.rules"}`,
	} {
		if _, err := runSuricata(t, root, args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const (
	zeekConn = `{"ts":1700000000.0,"uid":"C1","id.orig_h":"10.0.0.5","id.orig_p":53000,"id.resp_h":"10.0.0.53","id.resp_p":53,"proto":"udp","service":"dns","conn_state":"S0","orig_ip_bytes":72,"resp_ip_bytes":0}
{"ts":1700000001.0,"uid":"C2","id.orig_h":"10.0.0.5","id.orig_p":40000,"id.resp_h":"192.0.2.80","id.resp_p":80,"proto":"tcp","conn_state":"OTH","orig_ip_bytes":108,"resp_ip_bytes":5000}
{"ts":1700000002.0,"uid":"C3","id.orig_h":"10.0.0.5","id.orig_p":40001,"id.resp_h":"192.0.2.80","id.resp_p":80,"proto":"tcp","conn_state":"OTH","orig_ip_bytes":108,"resp_ip_bytes":0}
`
	zeekDNS = `{"ts":1700000000.0,"query":"exfil.sift-realbin.example","rcode_name":"NXDOMAIN"}
{"ts":1700000001.0,"query":"a.example","rcode_name":"NOERROR"}
{"ts":1700000002.0,"query":"a.example","rcode_name":"NOERROR"}
`
	zeekHTTP = `{"method":"GET","host":"sift.example","uri":"/sift-path","user_agent":"realbin","status_code":200}
`
	zeekNotice = `{"note":"Scan::Port_Scan","msg":"10.0.0.5 scanned 20 unique ports"}
`
	zeekCopy = `for a in "$@"; do case "$a" in Log::default_logdir=*) d="${a#Log::default_logdir=}";; esac; done; for f in "$FIXDIR"/*.log; do cp "$f" "$d/"; done`
)

func runZeek(t *testing.T, root, args string) (string, error) {
	t.Helper()
	return newZeekPcapTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(args))
}

func TestZeekPcapSummarisesItsLogs(t *testing.T) {
	root := workspace(t, "cap.pcap")
	argsFile := fakeIDS(t, "zeek", zeekCopy, map[string]string{"conn.log": zeekConn, "dns.log": zeekDNS, "http.log": zeekHTTP, "notice.log": zeekNotice}, 0)
	out, err := runZeek(t, root, `{"path":"cap.pcap"}`)
	if err != nil {
		t.Fatal(err)
	}
	if args := strings.Join(readLines(t, argsFile), " "); !strings.Contains(args, "-C -r ./cap.pcap LogAscii::use_json=T Log::default_logdir=") {
		t.Errorf("argv = %q", args)
	}
	for _, want := range []string{
		"records conn=3 dns=3 http=1 ssl=0 notice=1 weird=0 files=0",
		"connections: 3; protocols tcp=2 udp=1; services (none)=2 dns=1; states OTH=2 S0=1",
		"10.0.0.5 -> 192.0.2.80:80/tcp 5216 bytes in 2 connections",
		"dns: 3 records, 1 NXDOMAIN",
		"a.example x2",
		"longest dns names: exfil.sift-realbin.example",
		"GET sift.example/sift-path x1",
		"200 x1",
		"Scan::Port_Scan 10.0.0.5 scanned 20 unique ports x1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "5216 bytes") > strings.Index(out, "10.0.0.5 -> 10.0.0.53:53/udp") {
		t.Errorf("top talkers must list the heaviest first:\n%s", out)
	}
}

func TestZeekPcapNamesFailuresAndRefusesBadInput(t *testing.T) {
	root := workspace(t, "cap.pcap")
	fakeIDS(t, "zeek", ":", nil, 1)
	if _, err := runZeek(t, root, `{"path":"cap.pcap"}`); !errors.Is(err, ErrScannerOutput) {
		t.Errorf("exit 1: err = %v, want ErrScannerOutput", err)
	}
	fakeIDS(t, "zeek", zeekCopy, map[string]string{"conn.log": "not json\n"}, 0)
	if _, err := runZeek(t, root, `{"path":"cap.pcap"}`); !errors.Is(err, ErrScannerOutput) {
		t.Errorf("garbage log: err = %v, want ErrScannerOutput", err)
	}
	for name, args := range map[string]string{"nopath": `{}`, "escape": `{"path":"../cap.pcap"}`, "ghost": `{"path":"gone.pcap"}`} {
		if _, err := runZeek(t, root, args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestZeekPcapOnAnEmptyCaptureSaysSo(t *testing.T) {
	root := workspace(t, "cap.pcap")
	fakeIDS(t, "zeek", ":", nil, 0)
	out, err := runZeek(t, root, `{"path":"cap.pcap"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "records conn=0 dns=0 http=0 ssl=0 notice=0 weird=0 files=0") || strings.Contains(out, "connections:") {
		t.Errorf("empty capture output:\n%s", out)
	}
}
