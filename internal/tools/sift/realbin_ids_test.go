//go:build realbin

package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
)

const suricataRealRules = "alert tcp any any -> any 80 (msg:\"SIFT test http path\"; content:\"/sift-path\"; sid:1000001; rev:1;)\n" +
	"alert dns any any -> any any (msg:\"SIFT test dns exfil\"; dns.query; content:\"exfil\"; nocase; sid:1000002; rev:1;)\n"

// workspaceFiles lists what a run left in root, so a tool that writes beside the evidence shows up.
func workspaceFiles(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestRealBinSuricata(t *testing.T) {
	needBin(t, "suricata")
	root := testenv.TempDir(t)
	writePcap(t, filepath.Join(root, "cap.pcap"))
	writeFiles(t, root, map[string]string{"local.rules": suricataRealRules, "bad.pcap": "not a capture\n"})
	tl := newSuricataPcapTool(realHost(t, root))
	out := execTool(t, tl, `{"path":"cap.pcap","rules":"local.rules"}`)
	wantAll(t, out, "2 packets decoded, 2 alerts from 2 signatures (rules: local.rules)",
		"[severity 3] sid 1000001 SIFT test http path x1", "sid 1000002 SIFT test dns exfil x1",
		"10.0.0.5:53000 -> 10.0.0.53:53/udp", "exfil.sift-realbin.example x1")
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"path":"bad.pcap"}`)); !errors.Is(err, ErrScannerOutput) {
		t.Errorf("garbage capture: got %v, want ErrScannerOutput", err)
	}
	if got := len(workspaceFiles(t, root)); got != 3 {
		t.Errorf("the run must leave the workspace as it found it, got %v", workspaceFiles(t, root))
	}
}

func TestRealBinZeek(t *testing.T) {
	if _, err := exec.LookPath("zeek"); err != nil {
		t.Skip("zeek is not in Debian, so the pinned image has none; run this one by hand against a zeek install")
	}
	root := testenv.TempDir(t)
	writePcap(t, filepath.Join(root, "cap.pcap"))
	writeFiles(t, root, map[string]string{"bad.pcap": "not a capture\n"})
	tl := newZeekPcapTool(realHost(t, root))
	out := execTool(t, tl, `{"path":"cap.pcap"}`)
	wantAll(t, out, "records conn=2 dns=1", "connections: 2; protocols tcp=1 udp=1; services (none)=1 dns=1",
		"10.0.0.5 -> 192.0.2.80:80/tcp 108 bytes in 1 connections", "exfil.sift-realbin.example x1")
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"path":"bad.pcap"}`)); !errors.Is(err, ErrScannerOutput) {
		t.Errorf("garbage capture: got %v, want ErrScannerOutput", err)
	}
	if got := len(workspaceFiles(t, root)); got != 2 {
		t.Errorf("the run must leave the workspace as it found it, got %v", workspaceFiles(t, root))
	}
}
