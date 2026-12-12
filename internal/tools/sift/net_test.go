package sift

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestNetCalcInfoContainsOverlapSplitAndPort(t *testing.T) {
	tool := newNetCalcTool()

	out, err := tool.Execute(context.Background(), json.RawMessage(`{"action":"info","cidr":"10.24.0.5/22"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cidr: 10.24.0.0/22", "broadcast: 10.24.3.255", "netmask: 255.255.252.0", "1022 usable / 1024 total", "RFC1918"} {
		if !strings.Contains(out, want) {
			t.Errorf("net_calc info missing %q:\n%s", want, out)
		}
	}

	out, err = tool.Execute(context.Background(), json.RawMessage(`{"action":"contains","cidr":"10.24.0.0/22","ip":"10.24.2.99"}`))
	if err != nil || !strings.Contains(out, "= true") {
		t.Fatalf("unexpected contains output: %q err=%v", out, err)
	}

	out, err = tool.Execute(context.Background(), json.RawMessage(`{"action":"overlap","cidr":"10.24.0.0/22","cidr_b":"10.24.3.0/24"}`))
	if err != nil || !strings.Contains(out, "= true") {
		t.Fatalf("unexpected overlap output: %q err=%v", out, err)
	}

	out, err = tool.Execute(context.Background(), json.RawMessage(`{"action":"split","cidr":"192.168.10.0/24","new_prefix":26}`))
	if err != nil || !strings.Contains(out, "4 x /26") || !strings.Contains(out, "192.168.10.192/26") {
		t.Fatalf("unexpected split output: %q err=%v", out, err)
	}

	out, err = tool.Execute(context.Background(), json.RawMessage(`{"action":"port","port":179}`))
	if err != nil || !strings.Contains(out, "BGP") {
		t.Fatalf("unexpected port output: %q err=%v", out, err)
	}
}

func TestNetConfigLintAcrossAllFourDomains(t *testing.T) {
	dir := testenv.TempDir(t)
	cfg := strings.Join([]string{
		"enable password 7 0822455D0A16",
		"snmp-server community public RO",
		"transport input telnet ssh",
		"permit ip any any",
		"type filter hook input priority 0; policy accept;",
		"PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"ingress: [{}]",
		"ssl_protocols TLSv1 TLSv1.2;",
		"proxy_ssl_verify off;",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "sample.conf"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	tool := newNetConfigLintTool(dir)
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"sample.conf"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"enterprise_weak_password", "enterprise_default_snmp", "enterprise_telnet_enabled",
		"enterprise_permit_any_any", "nftables_default_accept", "wireguard_plaintext_private_key",
		"k8s_netpol_allow_all_ingress", "proxy_weak_tls", "proxy_ssl_verify_off",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("net_config_lint missing %q:\n%s", want, out)
		}
	}
}

func TestPcapInspectParsesClassicPcapWithTCPAndDNS(t *testing.T) {
	dir := testenv.TempDir(t)
	var buf bytes.Buffer
	// Classic PCAP global header (little-endian, linktype 1 = Ethernet)
	binary.Write(&buf, binary.LittleEndian, uint32(0xa1b2c3d4))
	binary.Write(&buf, binary.LittleEndian, uint16(2))
	binary.Write(&buf, binary.LittleEndian, uint16(4))
	binary.Write(&buf, binary.LittleEndian, int32(0))
	binary.Write(&buf, binary.LittleEndian, uint32(0))
	binary.Write(&buf, binary.LittleEndian, uint32(65535))
	binary.Write(&buf, binary.LittleEndian, uint32(1))

	writePkt := func(pkt []byte) {
		binary.Write(&buf, binary.LittleEndian, uint32(1700000000))
		binary.Write(&buf, binary.LittleEndian, uint32(0))
		binary.Write(&buf, binary.LittleEndian, uint32(len(pkt)))
		binary.Write(&buf, binary.LittleEndian, uint32(len(pkt)))
		buf.Write(pkt)
	}

	// Packet 1: Ethernet + IPv4 (10.0.0.1 -> 10.0.0.2) + TCP SYN to port 443
	tcpPkt := make([]byte, 14+20+20)
	binary.BigEndian.PutUint16(tcpPkt[12:14], 0x0800)
	tcpPkt[14] = 0x45
	tcpPkt[14+9] = 6 // TCP
	copy(tcpPkt[14+12:14+16], []byte{10, 0, 0, 1})
	copy(tcpPkt[14+16:14+20], []byte{10, 0, 0, 2})
	binary.BigEndian.PutUint16(tcpPkt[34+2:34+4], 443)
	tcpPkt[34+13] = 0x02 // SYN
	writePkt(tcpPkt)

	// Packet 2: Ethernet + IPv4 (10.0.0.1 -> 8.8.8.8) + UDP/53 DNS query for "example.com"
	dns := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	udpPkt := make([]byte, 14+20+8+len(dns))
	binary.BigEndian.PutUint16(udpPkt[12:14], 0x0800)
	udpPkt[14] = 0x45
	udpPkt[14+9] = 17 // UDP
	copy(udpPkt[14+12:14+16], []byte{10, 0, 0, 1})
	copy(udpPkt[14+16:14+20], []byte{8, 8, 8, 8})
	binary.BigEndian.PutUint16(udpPkt[34+2:34+4], 53)
	copy(udpPkt[34+8:], dns)
	writePkt(udpPkt)

	pcapPath := filepath.Join(dir, "capture.pcap")
	if err := os.WriteFile(pcapPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	tool := newPcapInspectTool(dir)
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"capture.pcap"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"packets: 2", "tcp_syn=1", "10.0.0.1->10.0.0.2", "tcp/443", "udp/53", "example.com (1)"} {
		if !strings.Contains(out, want) {
			t.Errorf("pcap_inspect missing %q:\n%s", want, out)
		}
	}
}
