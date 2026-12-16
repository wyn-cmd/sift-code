package sift

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsTypeDS     dnsmessage.Type = 43
	dnsTypeRRSIG  dnsmessage.Type = 46
	dnsTypeDNSKEY dnsmessage.Type = 48
	dnsTypeCAA    dnsmessage.Type = 257
)

// systemResolverAddr reads the first nameserver of resolv.conf. A host without
// one (Windows, a minimal container) has to be given a resolver in [sift.netprobe].
func systemResolverAddr() (string, error) {
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return "", ErrNetProbeNoResolver
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if ip := net.ParseIP(strings.SplitN(f[1], "%", 2)[0]); ip != nil {
				return net.JoinHostPort(ip.String(), "53"), nil
			}
		}
	}
	return "", ErrNetProbeNoResolver
}

// SystemResolver is the nameserver this host would use, for sift-code netprobe status.
func SystemResolver() (string, error) { return systemResolverAddr() }

// NormalizeResolver turns "ip" or "ip:port" into "ip:port"; it refuses a name,
// since a resolver given by name would itself need resolving.
func NormalizeResolver(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	host, port := s, "53"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if n, err := strconv.Atoi(port); ip == nil || err != nil || n < 1 || n > netProbeMaxPortNum {
		return "", fmt.Errorf("resolver %q must be an IP address, optionally with :port", s)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// transport is set when no answer arrived at all, as opposed to a resolver answering with a failure code.
type dnsReply struct {
	rcode     dnsmessage.RCode
	ad        bool
	answers   []dnsmessage.Resource
	transport bool
}

// answered reports whether the resolver gave a real answer, empty or not. NXDOMAIN counts: the name is known not to exist.
func (r dnsReply) answered() bool {
	return !r.transport && (r.rcode == dnsmessage.RCodeSuccess || r.rcode == dnsmessage.RCodeNameError)
}

func rcodeName(c dnsmessage.RCode) string {
	switch c {
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	}
	return fmt.Sprintf("rcode %d", uint16(c))
}

func typeName(t dnsmessage.Type) string {
	switch t {
	case dnsTypeCAA:
		return "CAA"
	case dnsTypeDNSKEY:
		return "DNSKEY"
	case dnsTypeDS:
		return "DS"
	}
	return strings.TrimPrefix(t.String(), "Type")
}

func (t *netProbeTool) dnsQuery(ctx context.Context, server, name string, qt dnsmessage.Type) (dnsReply, error) {
	nm, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return dnsReply{}, err
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return dnsReply{}, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	var opt dnsmessage.Resource
	if err := opt.Header.SetEDNS0(1232, dnsmessage.RCodeSuccess, true); err != nil {
		return dnsReply{}, err
	}
	opt.Body = &dnsmessage.OPTResource{}
	packed, err := (&dnsmessage.Message{
		Header:      dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true},
		Questions:   []dnsmessage.Question{{Name: nm, Type: qt, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{opt},
	}).Pack()
	if err != nil {
		return dnsReply{}, err
	}
	m, err := t.exchange(ctx, "udp", server, id, packed)
	if err == nil && m.Truncated {
		m, err = t.exchange(ctx, "tcp", server, id, packed)
	}
	if err != nil {
		return dnsReply{}, err
	}
	return dnsReply{rcode: m.RCode, ad: m.AuthenticData, answers: m.answers}, nil
}

type dnsWire struct {
	dnsmessage.Header
	answers []dnsmessage.Resource
}

func (t *netProbeTool) exchange(ctx context.Context, network, server string, id uint16, packed []byte) (dnsWire, error) {
	conn, err := t.dial(ctx, network, server)
	if err != nil {
		return dnsWire{}, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(netProbeStep)); err != nil {
		return dnsWire{}, err
	}
	out := packed
	if network == "tcp" {
		out = binary.BigEndian.AppendUint16(nil, uint16(len(packed)))
		out = append(out, packed...)
	}
	if _, err := conn.Write(out); err != nil {
		return dnsWire{}, err
	}
	for {
		var buf []byte
		if network == "tcp" {
			var n [2]byte
			if _, err := io.ReadFull(conn, n[:]); err != nil {
				return dnsWire{}, err
			}
			buf = make([]byte, binary.BigEndian.Uint16(n[:]))
			if _, err := io.ReadFull(conn, buf); err != nil {
				return dnsWire{}, err
			}
		} else {
			buf = make([]byte, 4096)
			n, err := conn.Read(buf)
			if err != nil {
				return dnsWire{}, err
			}
			buf = buf[:n]
		}
		var m dnsmessage.Message
		if err := m.Unpack(buf); err != nil || m.ID != id || !m.Response {
			if network == "tcp" {
				return dnsWire{}, errors.New("the resolver sent an unreadable or mismatched reply")
			}
			continue
		}
		return dnsWire{Header: m.Header, answers: m.Answers}, nil
	}
}

func ofType(rs []dnsmessage.Resource, t dnsmessage.Type) []dnsmessage.Resource {
	var out []dnsmessage.Resource
	for _, r := range rs {
		if r.Header.Type == t {
			out = append(out, r)
		}
	}
	return out
}

func rawData(r dnsmessage.Resource) []byte {
	if u, ok := r.Body.(*dnsmessage.UnknownResource); ok {
		return u.Data
	}
	return nil
}

func txtValues(rs []dnsmessage.Resource) []string {
	var out []string
	for _, r := range ofType(rs, dnsmessage.TypeTXT) {
		if b, ok := r.Body.(*dnsmessage.TXTResource); ok {
			out = append(out, strings.Join(b.TXT, ""))
		}
	}
	return out
}

var dnssecAlgs = map[byte]string{1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}
var dnssecWeakAlgs = []byte{1, 3, 5, 6, 7, 12}

func algName(a byte) string {
	if n, ok := dnssecAlgs[a]; ok {
		return n
	}
	return "algorithm " + strconv.Itoa(int(a))
}

type dnsProbe struct {
	t      *netProbeTool
	ctx    context.Context
	server string
	pace   *pacer
	notes  []string
}

func (p *dnsProbe) get(name string, qt dnsmessage.Type) dnsReply {
	if err := p.pace.wait(p.ctx); err != nil {
		return dnsReply{rcode: dnsmessage.RCodeServerFailure, transport: true}
	}
	r, err := p.t.dnsQuery(p.ctx, p.server, name, qt)
	if err != nil {
		p.notes = append(p.notes, fmt.Sprintf("the query for %s failed: %s", name, oneLine(err.Error(), 100)))
		return dnsReply{rcode: dnsmessage.RCodeServerFailure, transport: true}
	}
	if !r.answered() {
		p.notes = append(p.notes, fmt.Sprintf("the %s lookup for %s returned %s, so that part of the report is incomplete", typeName(qt), name, rcodeName(r.rcode)))
	}
	return r
}

func (t *netProbeTool) dnsCheck(ctx context.Context, domain string, pace *pacer) (string, error) {
	server, err := NormalizeResolver(func() string {
		if t.ep.Resolver != nil {
			return t.ep.Resolver()
		}
		return ""
	}())
	if err != nil {
		return "", err
	}
	if server == "" {
		if server, err = t.sysDNS(); err != nil {
			return "", err
		}
	}
	p := &dnsProbe{t: t, ctx: ctx, server: server, pace: pace}
	soa := p.get(domain, dnsmessage.TypeSOA)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if soa.rcode == dnsmessage.RCodeNameError {
		return fmt.Sprintf("dns_check %s via %s\n\nThe domain does not exist (NXDOMAIN).\n", domain, server), nil
	}
	if soa.transport {
		return "", fmt.Errorf("the resolver %s did not answer: %s", server, p.notes[0])
	}
	if !soa.answered() {
		return p.zoneRefused(domain, server, soa), nil
	}
	ns, mx, txt := p.get(domain, dnsmessage.TypeNS), p.get(domain, dnsmessage.TypeMX), p.get(domain, dnsmessage.TypeTXT)
	a, aaaa := p.get(domain, dnsmessage.TypeA), p.get(domain, dnsmessage.TypeAAAA)
	caa, dmarc := p.get(domain, dnsTypeCAA), p.get("_dmarc."+domain, dnsmessage.TypeTXT)
	key, ds := p.get(domain, dnsTypeDNSKEY), p.get(domain, dnsTypeDS)
	if err := ctx.Err(); err != nil {
		return "", err
	}

	var b strings.Builder
	var findings []string
	fmt.Fprintf(&b, "dns_check %s via resolver %s\n\n", domain, server)
	if s := ofType(soa.answers, dnsmessage.TypeSOA); len(s) > 0 {
		if body, ok := s[0].Body.(*dnsmessage.SOAResource); ok {
			fmt.Fprintf(&b, "SOA: primary %s, serial %d, refresh %ds, retry %ds, expire %ds, minimum %ds\n", body.NS.String(), body.Serial, body.Refresh, body.Retry, body.Expire, body.MinTTL)
		}
	}
	var names []string
	for _, r := range ofType(ns.answers, dnsmessage.TypeNS) {
		if body, ok := r.Body.(*dnsmessage.NSResource); ok {
			names = append(names, strings.TrimSuffix(body.NS.String(), "."))
		}
	}
	fmt.Fprintf(&b, "NS (%d): %s\n", len(names), orNone(strings.Join(names, ", ")))
	if len(names) == 1 {
		findings = append(findings, "[medium] only one name server is published; RFC 2182 asks for at least two")
	}
	var mxs []string
	nullMX := false
	for _, r := range ofType(mx.answers, dnsmessage.TypeMX) {
		if body, ok := r.Body.(*dnsmessage.MXResource); ok {
			if host := strings.TrimSuffix(body.MX.String(), "."); host == "" {
				nullMX = true
			} else {
				mxs = append(mxs, fmt.Sprintf("%d %s", body.Pref, host))
			}
		}
	}
	if nullMX {
		b.WriteString("MX: null MX (the domain says it accepts no mail)\n")
	} else {
		fmt.Fprintf(&b, "MX (%d): %s\n", len(mxs), orNone(strings.Join(mxs, ", ")))
	}
	fmt.Fprintf(&b, "A: %d, AAAA: %d\n", len(ofType(a.answers, dnsmessage.TypeA)), len(ofType(aaaa.answers, dnsmessage.TypeAAAA)))
	findings = append(findings, mailFindings(&b, len(mxs) > 0, txtValues(txt.answers), txtValues(dmarc.answers))...)
	fmt.Fprintf(&b, "CAA: %s\n", caaText(caa.answers))
	findings = append(findings, p.dnssec(&b, key, ds)...)
	for _, n := range p.notes {
		findings = append(findings, "[info] "+n)
	}
	joinFindings(&b, findings)
	return b.String(), nil
}

func caaText(rs []dnsmessage.Resource) string {
	var out []string
	for _, r := range ofType(rs, dnsTypeCAA) {
		if d := rawData(r); len(d) >= 2 && int(d[1])+2 <= len(d) {
			out = append(out, string(d[2:2+int(d[1])])+" "+string(d[2+int(d[1]):]))
		}
	}
	return orNone(strings.Join(out, "; "))
}

func mailFindings(b *strings.Builder, hasMX bool, txt, dmarc []string) []string {
	var spf, dm []string
	for _, v := range txt {
		if strings.HasPrefix(strings.ToLower(v), "v=spf1") {
			spf = append(spf, v)
		}
	}
	for _, v := range dmarc {
		if strings.HasPrefix(strings.ToUpper(v), "V=DMARC1") {
			dm = append(dm, v)
		}
	}
	fmt.Fprintf(b, "SPF: %s\nDMARC: %s\n", orNone(strings.Join(spf, " | ")), orNone(strings.Join(dm, " | ")))
	var f []string
	switch {
	case len(spf) > 1:
		f = append(f, "[medium] more than one SPF record is published, which makes SPF evaluation fail")
	case len(spf) == 0 && hasMX:
		f = append(f, "[medium] the domain receives mail but publishes no SPF record")
	case len(spf) == 1 && (strings.Contains(spf[0], " +all") || strings.Contains(spf[0], " ?all")):
		f = append(f, "[high] the SPF record ends in +all or ?all, which lets any sender pass")
	}
	switch {
	case len(dm) == 0 && hasMX:
		f = append(f, "[medium] the domain receives mail but publishes no DMARC record")
	case len(dm) == 1 && strings.Contains(strings.ReplaceAll(strings.ToLower(dm[0]), " ", ""), "p=none"):
		f = append(f, "[low] the DMARC policy is p=none, which only monitors")
	}
	return f
}

// dnssec reports what the zone publishes & whether the resolver validated it.
// It does not walk the chain of trust itself.
// zoneRefused reports a zone whose SOA the resolver would not answer. SERVFAIL
// means a failed DNSSEC validation or unreachable name servers; only a DS record
// at the parent points to the first.
func (p *dnsProbe) zoneRefused(domain, server string, soa dnsReply) string {
	ds := p.get(domain, dnsTypeDS)
	var b strings.Builder
	fmt.Fprintf(&b, "dns_check %s via resolver %s\n\nThe resolver answered %s for the zone's SOA, so no records could be read.\n\nFindings:\n", domain, server, rcodeName(soa.rcode))
	if len(ofType(ds.answers, dnsTypeDS)) > 0 {
		b.WriteString("- [high] the parent publishes a DS record & the resolver refuses to answer for the zone, which is what a validating resolver does when DNSSEC validation fails. Ask a non-validating resolver (sift-code netprobe resolver) to see the zone itself; this check cannot confirm the cause.\n")
	} else {
		b.WriteString("- [medium] the resolver refuses to answer for the zone. Its name servers may be unreachable or misconfigured; SERVFAIL alone does not say which.\n")
	}
	return b.String()
}

func (p *dnsProbe) dnssec(b *strings.Builder, key, ds dnsReply) []string {
	keys, dss := ofType(key.answers, dnsTypeDNSKEY), ofType(ds.answers, dnsTypeDS)
	var f []string
	switch {
	case !key.answered() || !ds.answered():
		b.WriteString("DNSSEC: unknown (a DNSKEY or DS lookup failed, see the notes below)\n")
		return nil
	case len(keys) == 0 && len(dss) == 0:
		b.WriteString("DNSSEC: not signed\n")
		return []string{"[low] DNSSEC is not enabled for this zone"}
	case len(keys) == 0:
		b.WriteString("DNSSEC: broken (DS at the parent, no DNSKEY)\n")
		return []string{"[high] the parent publishes a DS record but the zone has no DNSKEY; validating resolvers will fail every lookup"}
	case len(dss) == 0:
		b.WriteString("DNSSEC: zone is signed but has no DS record at the parent\n")
		f = append(f, "[medium] the zone is signed but the parent has no DS record, so the signatures are not anchored")
	default:
		b.WriteString("DNSSEC: signed\n")
	}
	var algs []string
	ksk := 0
	for _, r := range keys {
		d := rawData(r)
		if len(d) < 4 {
			continue
		}
		if binary.BigEndian.Uint16(d[0:2])&1 == 1 {
			ksk++
		}
		if n := algName(d[3]); !slices.Contains(algs, n) {
			algs = append(algs, n)
		}
		if slices.Contains(dnssecWeakAlgs, d[3]) {
			f = append(f, "[medium] a DNSKEY uses "+algName(d[3])+", which is deprecated or weak")
		}
	}
	fmt.Fprintf(b, "  DNSKEY: %d keys (%d key-signing), algorithms %s\n", len(keys), ksk, strings.Join(algs, ", "))
	digests := map[byte]bool{}
	for _, r := range dss {
		if d := rawData(r); len(d) >= 4 {
			digests[d[3]] = true
		}
	}
	if len(digests) == 1 && digests[1] {
		f = append(f, "[medium] every DS record uses the SHA-1 digest type")
	}
	if len(dss) > 0 {
		fmt.Fprintf(b, "  DS: %d records\n", len(dss))
	}
	now := p.t.now()
	for _, r := range ofType(key.answers, dnsTypeRRSIG) {
		d := rawData(r)
		if len(d) < 18 || dnsmessage.Type(binary.BigEndian.Uint16(d[0:2])) != dnsTypeDNSKEY {
			continue
		}
		exp := time.Unix(int64(binary.BigEndian.Uint32(d[8:12])), 0)
		left := exp.Sub(now)
		fmt.Fprintf(b, "  DNSKEY signature expires %s\n", exp.UTC().Format("2006-01-02 15:04 MST"))
		switch {
		case left < 0:
			f = append(f, "[high] the signature over the DNSKEY set has expired")
		case left < 72*time.Hour:
			f = append(f, "[medium] the signature over the DNSKEY set expires within 3 days")
		}
	}
	if key.ad {
		b.WriteString("  The resolver validated the answer (AD flag set)\n")
	} else {
		b.WriteString("  The resolver did not set the AD flag; it may not validate DNSSEC, so this does not show the chain is good\n")
	}
	return f
}
