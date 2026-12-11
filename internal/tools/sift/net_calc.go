package sift

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
)

type netCalcTool struct{}

func newNetCalcTool() *netCalcTool { return &netCalcTool{} }

func (t *netCalcTool) Name() string { return "net_calc" }
func (t *netCalcTool) Description() string {
	return "Deterministic IPv4/IPv6 CIDR and subnet calculator: inspect prefix details (network, broadcast, mask, wildcard, usable host range, RFC scope), check IP/subnet containment or overlap, split a CIDR into smaller subnets, or look up well-known network ports."
}
func (t *netCalcTool) ReadOnly() bool { return true }
func (t *netCalcTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["info", "contains", "overlap", "split", "port"], "description": "Calculation to perform." },
    "cidr": { "type": "string", "description": "Primary IPv4 or IPv6 CIDR (e.g. 10.24.0.0/22 or 2001:db8::/48)." },
    "cidr_b": { "type": "string", "description": "Second CIDR for overlap checks." },
    "ip": { "type": "string", "description": "IP address (or CIDR) to test with action=contains." },
    "new_prefix": { "type": "integer", "description": "Target prefix length for action=split." },
    "port": { "type": "integer", "description": "Port number for action=port." }
  }
}`)
}

var wellKnownPorts = map[int]string{
	20: "FTP-data (TCP)", 21: "FTP (TCP)", 22: "SSH (TCP)", 23: "Telnet (TCP - insecure)",
	25: "SMTP (TCP)", 53: "DNS (UDP/TCP)", 67: "DHCP server (UDP)", 68: "DHCP client (UDP)",
	80: "HTTP (TCP)", 123: "NTP (UDP)", 161: "SNMP (UDP)", 162: "SNMP-trap (UDP)",
	179: "BGP (TCP)", 389: "LDAP (TCP/UDP)", 443: "HTTPS (TCP/UDP QUIC)", 445: "SMB (TCP)",
	500: "IKE/IPsec (UDP)", 514: "Syslog (UDP)", 636: "LDAPS (TCP)", 830: "NETCONF over SSH (TCP)",
	1194: "OpenVPN (UDP/TCP)", 1812: "RADIUS auth (UDP)", 1813: "RADIUS acct (UDP)",
	2379: "etcd client (TCP)", 3306: "MySQL (TCP)", 3389: "RDP (TCP/UDP)", 4500: "IPsec NAT-T (UDP)",
	4789: "VXLAN (UDP)", 5432: "PostgreSQL (TCP)", 6379: "Redis (TCP)", 6443: "Kubernetes API (TCP)",
	8080: "HTTP-alt (TCP)", 8443: "HTTPS-alt (TCP)", 9090: "Prometheus (TCP)", 51820: "WireGuard (UDP)",
}

func (t *netCalcTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Action    string `json:"action"`
		CIDR      string `json:"cidr"`
		CIDRB     string `json:"cidr_b"`
		IP        string `json:"ip"`
		NewPrefix int    `json:"new_prefix"`
		Port      int    `json:"port"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("net_calc: invalid args: %w", err)
	}

	switch args.Action {
	case "info":
		p, err := netip.ParsePrefix(strings.TrimSpace(args.CIDR))
		if err != nil {
			return "", fmt.Errorf("net_calc: invalid cidr %q: %w", args.CIDR, err)
		}
		return formatPrefixInfo(p), nil

	case "contains":
		p, err := netip.ParsePrefix(strings.TrimSpace(args.CIDR))
		if err != nil {
			return "", fmt.Errorf("net_calc: invalid cidr %q: %w", args.CIDR, err)
		}
		target := strings.TrimSpace(args.IP)
		if strings.Contains(target, "/") {
			sub, err := netip.ParsePrefix(target)
			if err != nil {
				return "", fmt.Errorf("net_calc: invalid target cidr %q: %w", target, err)
			}
			contained := p.Bits() <= sub.Bits() && p.Contains(sub.Masked().Addr())
			return fmt.Sprintf("net_calc(contains): %s contains %s = %v", p.Masked(), sub.Masked(), contained), nil
		}
		addr, err := netip.ParseAddr(target)
		if err != nil {
			return "", fmt.Errorf("net_calc: invalid ip %q: %w", target, err)
		}
		return fmt.Sprintf("net_calc(contains): %s contains %s = %v", p.Masked(), addr, p.Contains(addr)), nil

	case "overlap":
		a, err := netip.ParsePrefix(strings.TrimSpace(args.CIDR))
		if err != nil {
			return "", fmt.Errorf("net_calc: invalid cidr %q: %w", args.CIDR, err)
		}
		b, err := netip.ParsePrefix(strings.TrimSpace(args.CIDRB))
		if err != nil {
			return "", fmt.Errorf("net_calc: invalid cidr_b %q: %w", args.CIDRB, err)
		}
		return fmt.Sprintf("net_calc(overlap): %s overlaps %s = %v", a.Masked(), b.Masked(), a.Overlaps(b)), nil

	case "split":
		p, err := netip.ParsePrefix(strings.TrimSpace(args.CIDR))
		if err != nil {
			return "", fmt.Errorf("net_calc: invalid cidr %q: %w", args.CIDR, err)
		}
		return formatPrefixSplit(p, args.NewPrefix)

	case "port":
		if args.Port < 0 || args.Port > 65535 {
			return "", fmt.Errorf("net_calc: port %d out of range 0..65535", args.Port)
		}
		if desc, ok := wellKnownPorts[args.Port]; ok {
			return fmt.Sprintf("port %d: %s", args.Port, desc), nil
		}
		return fmt.Sprintf("port %d: no built-in service description", args.Port), nil

	default:
		return "", fmt.Errorf("net_calc: unknown action %q", args.Action)
	}
}

func formatPrefixInfo(p netip.Prefix) string {
	m := p.Masked()
	addr := m.Addr()
	bits := m.Bits()
	var b strings.Builder
	fmt.Fprintf(&b, "cidr: %s\n", m.String())
	if addr.Is4() {
		a4 := addr.As4()
		netInt := binary.BigEndian.Uint32(a4[:])
		var mask uint32
		if bits > 0 {
			mask = ^uint32(0) << (32 - bits)
		}
		wild := ^mask
		bcastInt := netInt | wild
		var maskB, wildB, bcastB [4]byte
		binary.BigEndian.PutUint32(maskB[:], mask)
		binary.BigEndian.PutUint32(wildB[:], wild)
		binary.BigEndian.PutUint32(bcastB[:], bcastInt)

		total := uint64(1) << (32 - bits)
		usable := total
		first, last := netInt, bcastInt
		if bits <= 30 {
			usable = total - 2
			first = netInt + 1
			last = bcastInt - 1
		}
		var firstB, lastB [4]byte
		binary.BigEndian.PutUint32(firstB[:], first)
		binary.BigEndian.PutUint32(lastB[:], last)

		fmt.Fprintf(&b, "network: %s\n", addr)
		fmt.Fprintf(&b, "broadcast: %s\n", netip.AddrFrom4(bcastB))
		fmt.Fprintf(&b, "netmask: %s (wildcard: %s)\n", netip.AddrFrom4(maskB), netip.AddrFrom4(wildB))
		fmt.Fprintf(&b, "usable_range: %s - %s (%d usable / %d total)\n", netip.AddrFrom4(firstB), netip.AddrFrom4(lastB), usable, total)
		fmt.Fprintf(&b, "scope: %s\n", classifyAddr(addr))
		return b.String()
	}

	// IPv6
	hostBits := 128 - bits
	total := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
	fmt.Fprintf(&b, "network: %s\n", addr)
	fmt.Fprintf(&b, "prefix_len: /%d (%d host bits, %s addresses)\n", bits, hostBits, total.String())
	fmt.Fprintf(&b, "scope: %s\n", classifyAddr(addr))
	return b.String()
}

func classifyAddr(addr netip.Addr) string {
	switch {
	case addr.IsLoopback():
		return "loopback"
	case addr.IsPrivate():
		return "private (RFC1918 / RFC4193 ULA)"
	case addr.IsLinkLocalUnicast():
		return "link-local unicast"
	case addr.IsMulticast():
		return "multicast"
	case addr.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(addr):
		return "shared address space / CGNAT (RFC6598)"
	case addr.Is4() && (netip.MustParsePrefix("192.0.2.0/24").Contains(addr) || netip.MustParsePrefix("198.51.100.0/24").Contains(addr) || netip.MustParsePrefix("203.0.113.0/24").Contains(addr)):
		return "documentation (RFC5737)"
	default:
		return "global/public"
	}
}

func formatPrefixSplit(p netip.Prefix, newBits int) (string, error) {
	m := p.Masked()
	maxBits := m.Addr().BitLen()
	if newBits <= m.Bits() || newBits > maxBits {
		return "", fmt.Errorf("net_calc: new_prefix /%d must be between /%d and /%d", newBits, m.Bits()+1, maxBits)
	}
	shift := newBits - m.Bits()
	if shift > 16 {
		return "", fmt.Errorf("net_calc: split delta /%d -> /%d exceeds safe display limit (max +16 bits)", m.Bits(), newBits)
	}
	count := 1 << shift
	const capDisplay = 64
	show := count
	if show > capDisplay {
		show = capDisplay
	}

	var b strings.Builder
	fmt.Fprintf(&b, "net_calc(split): %s -> %d x /%d subnets", m, count, newBits)
	if count > capDisplay {
		fmt.Fprintf(&b, " (showing first %d)", capDisplay)
	}
	b.WriteByte('\n')

	if m.Addr().Is4() {
		a4 := m.Addr().As4()
		base := binary.BigEndian.Uint32(a4[:])
		step := uint32(1) << (32 - newBits)
		for i := 0; i < show; i++ {
			var cur [4]byte
			binary.BigEndian.PutUint32(cur[:], base+uint32(i)*step)
			fmt.Fprintf(&b, "- %s\n", netip.PrefixFrom(netip.AddrFrom4(cur), newBits))
		}
		return b.String(), nil
	}

	// IPv6 split via big.Int
	a16 := m.Addr().As16()
	base := new(big.Int).SetBytes(a16[:])
	step := new(big.Int).Lsh(big.NewInt(1), uint(128-newBits))
	for i := 0; i < show; i++ {
		cur := new(big.Int).Add(base, new(big.Int).Mul(big.NewInt(int64(i)), step))
		var buf [16]byte
		cur.FillBytes(buf[:])
		fmt.Fprintf(&b, "- %s\n", netip.PrefixFrom(netip.AddrFrom16(buf), newBits))
	}
	return b.String(), nil
}
