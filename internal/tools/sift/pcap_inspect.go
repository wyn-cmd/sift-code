package sift

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type pcapInspectTool struct {
	root string
}

func newPcapInspectTool(root string) *pcapInspectTool { return &pcapInspectTool{root: root} }

func (t *pcapInspectTool) Name() string { return "pcap_inspect" }
func (t *pcapInspectTool) Description() string {
	return "Pure-Go packet capture inspector for .pcap and .pcapng files (no libpcap/tshark required). Summarizes packet count, bytes, protocol breakdown, top IPv4 talkers, top destination ports, TCP SYN/RST counts, and DNS query names."
}
func (t *pcapInspectTool) ReadOnly() bool { return true }
func (t *pcapInspectTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Relative path to the .pcap or .pcapng file within the workspace." },
    "max_packets": { "type": "integer", "description": "Maximum packets to inspect (default: 50000, max: 200000)." }
  }
}`)
}

type pcapStats struct {
	format     string
	packets    int
	totalBytes int64
	protos     map[string]int
	talkers    map[string]int
	dstPorts   map[string]int
	dnsNames   map[string]int
	tcpSYN     int
	tcpRST     int
}

func (t *pcapInspectTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path       string `json:"path"`
		MaxPackets int    `json:"max_packets"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("pcap_inspect: invalid args: %w", err)
	}
	if args.MaxPackets <= 0 {
		args.MaxPackets = 50000
	}
	if args.MaxPackets > 200000 {
		args.MaxPackets = 200000
	}

	target, ok := resolveConfinedPath(t.root, args.Path)
	if !ok {
		return "", fmt.Errorf("pcap_inspect: path %q escapes workspace root", args.Path)
	}
	f, err := os.Open(target)
	if err != nil {
		return "", fmt.Errorf("pcap_inspect: %w", err)
	}
	defer f.Close()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return "", fmt.Errorf("pcap_inspect: file too short: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}

	st := &pcapStats{
		protos:   map[string]int{},
		talkers:  map[string]int{},
		dstPorts: map[string]int{},
		dnsNames: map[string]int{},
	}

	magicLE := binary.LittleEndian.Uint32(magic[:])
	switch magicLE {
	case 0xa1b2c3d4, 0xa1b23c4d:
		st.format = "pcap (little-endian)"
		if err := parseClassicPcap(ctx, f, binary.LittleEndian, args.MaxPackets, st); err != nil {
			return "", err
		}
	case 0xd4c3b2a1, 0x4d3cb2a1:
		st.format = "pcap (big-endian)"
		if err := parseClassicPcap(ctx, f, binary.BigEndian, args.MaxPackets, st); err != nil {
			return "", err
		}
	case 0x0a0d0d0a:
		st.format = "pcapng"
		if err := parsePcapNG(ctx, f, args.MaxPackets, st); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("pcap_inspect: unrecognized capture magic 0x%08x (expected pcap or pcapng)", magicLE)
	}

	rel, _ := filepath.Rel(t.root, target)
	var b strings.Builder
	fmt.Fprintf(&b, "pcap_inspect: %s [%s]\n", rel, st.format)
	fmt.Fprintf(&b, "packets: %d (%d bytes) | tcp_syn=%d, tcp_rst=%d\n", st.packets, st.totalBytes, st.tcpSYN, st.tcpRST)
	if len(st.protos) > 0 {
		fmt.Fprintf(&b, "protocols: %s\n", formatTopCounts(st.protos, 8))
	}
	if len(st.talkers) > 0 {
		fmt.Fprintf(&b, "top_flows: %s\n", formatTopCounts(st.talkers, 10))
	}
	if len(st.dstPorts) > 0 {
		fmt.Fprintf(&b, "top_dst_ports: %s\n", formatTopCounts(st.dstPorts, 10))
	}
	if len(st.dnsNames) > 0 {
		fmt.Fprintf(&b, "top_dns_queries: %s\n", formatTopCounts(st.dnsNames, 10))
	}
	return b.String(), nil
}

func parseClassicPcap(ctx context.Context, r io.Reader, order binary.ByteOrder, maxPackets int, st *pcapStats) error {
	var ghdr [24]byte
	if _, err := io.ReadFull(r, ghdr[:]); err != nil {
		return fmt.Errorf("pcap_inspect: truncated global header: %w", err)
	}
	linkType := order.Uint32(ghdr[20:24])
	var phdr [16]byte
	for st.packets < maxPackets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := io.ReadFull(r, phdr[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return err
		}
		inclLen := order.Uint32(phdr[8:12])
		if inclLen > 1<<20 {
			return fmt.Errorf("pcap_inspect: invalid packet length %d", inclLen)
		}
		pkt := make([]byte, inclLen)
		if _, err := io.ReadFull(r, pkt); err != nil {
			return nil
		}
		st.packets++
		st.totalBytes += int64(inclLen)
		inspectPacket(linkType, pkt, st)
	}
	return nil
}

func parsePcapNG(ctx context.Context, r io.Reader, maxPackets int, st *pcapStats) error {
	var bhdr [8]byte
	for st.packets < maxPackets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := io.ReadFull(r, bhdr[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return err
		}
		blockType := binary.LittleEndian.Uint32(bhdr[0:4])
		blockLen := binary.LittleEndian.Uint32(bhdr[4:8])
		if blockLen < 12 || blockLen > 16<<20 {
			return nil
		}
		bodyLen := blockLen - 8
		body := make([]byte, bodyLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil
		}
		// Enhanced Packet Block (type 6): iface(4) + ts(8) + capLen(4) + origLen(4) + data
		if blockType == 6 && len(body) >= 20 {
			capLen := binary.LittleEndian.Uint32(body[12:16])
			if int(20+capLen) <= len(body) {
				pkt := body[20 : 20+capLen]
				st.packets++
				st.totalBytes += int64(capLen)
				inspectPacket(1, pkt, st)
			}
		}
	}
	return nil
}

func inspectPacket(linkType uint32, pkt []byte, st *pcapStats) {
	offset := 0
	var etherType uint16
	switch linkType {
	case 1: // Ethernet
		if len(pkt) < 14 {
			return
		}
		etherType = binary.BigEndian.Uint16(pkt[12:14])
		offset = 14
		if etherType == 0x8100 && len(pkt) >= 18 { // 802.1Q VLAN
			etherType = binary.BigEndian.Uint16(pkt[16:18])
			offset = 18
		}
	case 101: // Raw IP
		if len(pkt) < 1 {
			return
		}
		if pkt[0]>>4 == 4 {
			etherType = 0x0800
		} else if pkt[0]>>4 == 6 {
			etherType = 0x86dd
		}
	default:
		st.protos[fmt.Sprintf("linktype_%d", linkType)]++
		return
	}

	if etherType == 0x0806 {
		st.protos["ARP"]++
		return
	}
	if etherType == 0x86dd {
		st.protos["IPv6"]++
		return
	}
	if etherType != 0x0800 || len(pkt) < offset+20 {
		st.protos[fmt.Sprintf("eth_0x%04x", etherType)]++
		return
	}

	ip := pkt[offset:]
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl {
		return
	}
	proto := ip[9]
	src := netip.AddrFrom4([4]byte(ip[12:16]))
	dst := netip.AddrFrom4([4]byte(ip[16:20]))
	st.talkers[src.String()+"->"+dst.String()]++

	payload := ip[ihl:]
	switch proto {
	case 1:
		st.protos["ICMP"]++
	case 6: // TCP
		st.protos["TCP"]++
		if len(payload) >= 14 {
			dstPort := binary.BigEndian.Uint16(payload[2:4])
			flags := payload[13]
			st.dstPorts[fmt.Sprintf("tcp/%d", dstPort)]++
			if flags&0x02 != 0 && flags&0x10 == 0 {
				st.tcpSYN++
			}
			if flags&0x04 != 0 {
				st.tcpRST++
			}
		}
	case 17: // UDP
		st.protos["UDP"]++
		if len(payload) >= 8 {
			srcPort := binary.BigEndian.Uint16(payload[0:2])
			dstPort := binary.BigEndian.Uint16(payload[2:4])
			st.dstPorts[fmt.Sprintf("udp/%d", dstPort)]++
			if (dstPort == 53 || srcPort == 53) && len(payload) > 20 {
				if qname := parseDNSQName(payload[8:]); qname != "" {
					st.dnsNames[qname]++
				}
			}
		}
	default:
		st.protos[fmt.Sprintf("ip_proto_%d", proto)]++
	}
}

func parseDNSQName(dns []byte) string {
	// Standard DNS header is 12 bytes; check QR=0 (query) and QDCOUNT >= 1.
	if len(dns) < 17 || (dns[2]&0x80) != 0 || binary.BigEndian.Uint16(dns[4:6]) == 0 {
		return ""
	}
	pos := 12
	var labels []string
	for pos < len(dns) && len(labels) < 16 {
		l := int(dns[pos])
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || pos+1+l > len(dns) {
			return ""
		}
		labels = append(labels, string(dns[pos+1:pos+1+l]))
		pos += 1 + l
	}
	return strings.ToLower(strings.Join(labels, "."))
}
