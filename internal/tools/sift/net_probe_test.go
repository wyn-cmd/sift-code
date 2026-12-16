package sift

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"reasonix/internal/contract/tool"
)

var loopback = []net.IP{net.ParseIP("127.0.0.1")}

func probeTool(t *testing.T, scope ...string) *netProbeTool {
	t.Helper()
	pt := newNetProbeTool(scannerHost{root: workspace(t), eng: testAuthority}, NetProbeEndpoint{RateLimit: 100, Scope: func() []string { return scope }})
	pt.resolve = func(context.Context, string) ([]net.IP, error) { return loopback, nil }
	pt.now = func() time.Time { return time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC) }
	return pt
}

func runProbe(t *testing.T, pt *netProbeTool, args string) (string, error) {
	t.Helper()
	return pt.Execute(context.Background(), json.RawMessage(args))
}

func tlsServer(t *testing.T, min uint16) int {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: min}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

func TestNetProbeTLSListsVersionsSuitesAndJudgesTheChain(t *testing.T) {
	port := tlsServer(t, tls.VersionTLS10)
	out, err := runProbe(t, probeTool(t, "127.0.0.1"), `{"check":"tls","target":"127.0.0.1","port":`+strconv.Itoa(port)+`}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TLS 1.0: accepted", "TLS 1.1: accepted", "TLS 1.2: accepted", "TLS 1.3: accepted", "TLS_AES_128_GCM_SHA256",
		"[medium] TLS 1.0 is enabled", "[medium] TLS 1.1 is enabled", "Chain: NOT trusted", "[high] the certificate chain is not trusted", "ALPN"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "ECDHE_RSA") < 2 {
		t.Errorf("TLS 1.2 should list more than one accepted suite:\n%s", out)
	}
}

func TestNetProbeTLSOnAModernServerRaisesNoVersionFinding(t *testing.T) {
	port := tlsServer(t, tls.VersionTLS12)
	out, err := runProbe(t, probeTool(t, "127.0.0.1"), `{"check":"tls","target":"127.0.0.1","port":`+strconv.Itoa(port)+`}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TLS 1.0: not accepted", "TLS 1.1: not accepted", "TLS 1.2: accepted", "TLS 1.3: accepted"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "is enabled; it is deprecated") || strings.Contains(out, "TLS 1.3 is not offered") {
		t.Errorf("a TLS 1.2+ server got a version finding:\n%s", out)
	}
}

func TestNetProbeTLSAgainstAPortThatIsNotTLSSaysSo(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	_, err = runProbe(t, probeTool(t, "127.0.0.1"), `{"check":"tls","target":"127.0.0.1","port":`+p+`}`)
	if err == nil || !strings.Contains(err.Error(), "did not complete a TLS handshake") {
		t.Fatalf("err = %v, want a clear refusal", err)
	}
}

func TestNetProbeRefusesBadInputBeforeAnythingIsSent(t *testing.T) {
	var dialled atomic.Int32
	pt := probeTool(t, "127.0.0.1")
	pt.dial = func(context.Context, string, string) (net.Conn, error) {
		dialled.Add(1)
		return nil, errors.New("unreachable")
	}
	pt.sysDNS = func() (string, error) { dialled.Add(1); return "", ErrNetProbeNoResolver }
	for _, c := range []string{`{}`, `{"check":"scan","target":"127.0.0.1"}`, `{"check":"tls","target":"https://x.example/"}`, `{"check":"tls","target":"a.example,b.example"}`,
		`{"check":"tls","target":"127.0.0.1","port":70000}`, `{"check":"tls","target":"127.0.0.1","port":-1}`, `{"check":"dns","target":"127.0.0.1"}`, `{"check":"dns","target":"nodots"}`, `{"check":"dns","target":"-bad.example"}`} {
		if _, err := runProbe(t, pt, c); !errors.Is(err, ErrScanRejected) {
			t.Errorf("%s: err = %v, want ErrScanRejected", c, err)
		}
	}
	if dialled.Load() != 0 {
		t.Fatalf("%d connections were made for refused requests", dialled.Load())
	}
	real := newNetProbeTool(scannerHost{root: workspace(t), eng: testAuthority}, NetProbeEndpoint{Scope: func() []string { return []string{"127.0.0.1", "169.254.169.254"} }})
	for _, target := range []string{"0.0.0.0", "224.0.0.1", "ff02::1"} {
		if _, err := real.Execute(context.Background(), json.RawMessage(`{"check":"tcp_ping","target":"`+target+`"}`)); !errors.Is(err, ErrScanRejected) {
			t.Errorf("%s: err = %v, want ErrScanRejected even when listed in scope", target, err)
		}
	}
}

func TestNetProbeAllowsScopedLoopbackAndMetadataTargets(t *testing.T) {
	var dialled []string
	pt := newNetProbeTool(scannerHost{root: workspace(t), eng: testAuthority}, NetProbeEndpoint{
		Scope: func() []string { return []string{"127.0.0.1", "169.254.169.254"} },
	})
	pt.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
	}
	for _, target := range []string{"127.0.0.1", "169.254.169.254"} {
		out, err := pt.Execute(context.Background(), json.RawMessage(`{"check":"tcp_ping","target":"`+target+`","count":1}`))
		if err != nil || !strings.Contains(out, "timed out") {
			t.Errorf("%s: err=%v out=%s", target, err, out)
		}
	}
	if len(dialled) != 2 || !strings.HasPrefix(dialled[0], "127.0.0.1:") || !strings.HasPrefix(dialled[1], "169.254.169.254:") {
		t.Fatalf("dialled = %v", dialled)
	}
}

func TestNetProbeOutOfScopeNeedsAPersonAndHonoursNo(t *testing.T) {
	var dialled atomic.Int32
	pt := probeTool(t, "10.30.0.0/24")
	pt.dial = func(context.Context, string, string) (net.Conn, error) {
		dialled.Add(1)
		return nil, errors.New("unreachable")
	}
	_, err := runProbe(t, pt, `{"check":"tcp_ping","target":"127.0.0.1"}`)
	if !errors.Is(err, ErrNetProbeApprovalRequired) || !strings.Contains(err.Error(), "sift-code netprobe scope add 127.0.0.1") {
		t.Fatalf("err = %v, want ErrNetProbeApprovalRequired naming the scope command", err)
	}
	answer := &scanAnswer{allow: false}
	_, err = pt.Execute(tool.WithActiveScanApprover(context.Background(), answer), json.RawMessage(`{"check":"tcp_ping","target":"127.0.0.1"}`))
	if !errors.Is(err, ErrNetProbeDenied) || len(answer.asked) != 1 || answer.asked[0].Scanner != "net_probe" || answer.asked[0].Profile != "tcp-connects" {
		t.Fatalf("err = %v, asked %+v", err, answer.asked)
	}
	if dialled.Load() != 0 {
		t.Fatal("a connection was made after the user declined")
	}
}

func TestNetProbeApprovedProbeDialsOnlyTheApprovedAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	pt := probeTool(t)
	var dialled []string
	d := &net.Dialer{Timeout: time.Second}
	pt.dial = func(ctx context.Context, n, a string) (net.Conn, error) {
		dialled = append(dialled, a)
		return d.DialContext(ctx, n, a)
	}
	answer := &scanAnswer{allow: true}
	out, err := pt.Execute(tool.WithActiveScanApprover(context.Background(), answer), json.RawMessage(`{"check":"tcp_ping","target":"a-name.example","port":`+p+`,"count":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(dialled) != 3 || dialled[0] != "127.0.0.1:"+p || dialled[1] != dialled[0] {
		t.Fatalf("dialled %v, want three connects to the approved address only", dialled)
	}
	for _, want := range []string{"3 sent, 3 connected, 0 refused", "connect time min/avg/max", "not ICMP"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestNetProbeTCPPingTellsRefusedFromTimedOut(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, p, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	out, err := runProbe(t, probeTool(t, "127.0.0.1"), `{"check":"tcp_ping","target":"127.0.0.1","port":`+p+`,"count":2}`)
	if err != nil || !strings.Contains(out, "0 connected, 2 refused") || !strings.Contains(out, "nothing listens") {
		t.Fatalf("closed port: %v\n%s", err, out)
	}
	pt := probeTool(t, "127.0.0.1")
	pt.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
	}
	out, err = runProbe(t, pt, `{"check":"tcp_ping","target":"127.0.0.1","count":2}`)
	if err != nil || !strings.Contains(out, "0 connected, 0 refused, 2 timed out") {
		t.Fatalf("timeouts: %v\n%s", err, out)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestNetProbePacesProbesToTheConfiguredRate(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	pt := probeTool(t, "127.0.0.1")
	pt.ep.RateLimit = 10
	start := time.Now()
	if _, err := runProbe(t, pt, `{"check":"tcp_ping","target":"127.0.0.1","port":`+p+`,"count":4}`); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 280*time.Millisecond {
		t.Errorf("4 probes at 10/s took %v, want at least 300ms", took)
	}
}

type fakeDNS struct {
	answers   map[string][]dnsmessage.Resource
	rcode     map[string]dnsmessage.RCode
	ad        bool
	truncated bool
}

func dnsRR(name string, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: 300}, Body: body}
}

func rawRR(name string, typ dnsmessage.Type, data []byte) dnsmessage.Resource {
	return dnsRR(name, &dnsmessage.UnknownResource{Type: typ, Data: data})
}

func (f *fakeDNS) reply(q []byte, udp bool) []byte {
	var m dnsmessage.Message
	if m.Unpack(q) != nil || len(m.Questions) != 1 {
		return nil
	}
	qs := m.Questions[0]
	key := strings.TrimSuffix(strings.ToLower(qs.Name.String()), ".") + "/" + strconv.Itoa(int(qs.Type))
	out := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true, AuthenticData: f.ad, RCode: f.rcode[key]}, Questions: m.Questions, Answers: f.answers[key]}
	if udp && f.truncated {
		out.Truncated, out.Answers = true, nil
	}
	b, _ := out.Pack()
	return b
}

func (f *fakeDNS) serve(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := f.reply(buf[:n], true); r != nil {
				pc.WriteTo(r, addr)
			}
		}
	}()
	tl, err := net.Listen("tcp", pc.LocalAddr().String())
	if err == nil {
		t.Cleanup(func() { tl.Close() })
		go func() {
			for {
				c, err := tl.Accept()
				if err != nil {
					return
				}
				var n [2]byte
				if _, err := c.Read(n[:]); err == nil {
					q := make([]byte, binary.BigEndian.Uint16(n[:]))
					if _, err := c.Read(q); err == nil {
						r := f.reply(q, false)
						c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
					}
				}
				c.Close()
			}
		}()
	}
	return pc.LocalAddr().String()
}

func dnskeyData(flags uint16, alg byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, flags), 3, alg, 1, 2, 3, 4)
}

func rrsigData(covered dnsmessage.Type, alg byte, expires time.Time) []byte {
	d := binary.BigEndian.AppendUint16(nil, uint16(covered))
	d = append(d, alg, 2)
	d = binary.BigEndian.AppendUint32(d, 3600)
	d = binary.BigEndian.AppendUint32(d, uint32(expires.Unix()))
	d = binary.BigEndian.AppendUint32(d, uint32(expires.Add(-30*24*time.Hour).Unix()))
	d = binary.BigEndian.AppendUint16(d, 12345)
	return append(d, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 9, 9, 9)
}

func soaRR() dnsmessage.Resource {
	return dnsRR("example.test", &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns1.example.test."), MBox: dnsmessage.MustNewName("h.example.test."), Serial: 7, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 300})
}

func dnsTool(t *testing.T, f *fakeDNS) *netProbeTool {
	t.Helper()
	addr := f.serve(t)
	pt := probeTool(t, "example.test")
	pt.sysDNS = func() (string, error) { return addr, nil }
	return pt
}

func TestNetProbeDNSReportsRecordsMailPostureAndDNSSEC(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	f := &fakeDNS{ad: true, answers: map[string][]dnsmessage.Resource{
		"example.test/6":         {soaRR()},
		"example.test/2":         {dnsRR("example.test", &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns1.example.test.")})},
		"example.test/15":        {dnsRR("example.test", &dnsmessage.MXResource{Pref: 10, MX: dnsmessage.MustNewName("mail.example.test.")})},
		"example.test/16":        {dnsRR("example.test", &dnsmessage.TXTResource{TXT: []string{"v=spf1 ip4:192.0.2.1 +all"}})},
		"example.test/1":         {dnsRR("example.test", &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})},
		"_dmarc.example.test/16": {dnsRR("_dmarc.example.test", &dnsmessage.TXTResource{TXT: []string{"v=DMARC1; p=none"}})},
		"example.test/257":       {rawRR("example.test", dnsTypeCAA, append([]byte{0, 5}, []byte("issuele.encrypt")...))},
		"example.test/48": {rawRR("example.test", dnsTypeDNSKEY, dnskeyData(257, 13)), rawRR("example.test", dnsTypeDNSKEY, dnskeyData(256, 13)),
			rawRR("example.test", dnsTypeRRSIG, rrsigData(dnsTypeDNSKEY, 13, now.Add(48*time.Hour)))},
		"example.test/43": {rawRR("example.test", dnsTypeDS, []byte{0x30, 0x39, 13, 2, 9, 9})},
	}}
	out, err := runProbe(t, dnsTool(t, f), `{"check":"dns","target":"example.test"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SOA: primary ns1.example.test.", "NS (1): ns1.example.test", "MX (1): 10 mail.example.test", "A: 1, AAAA: 0", "CAA: issue", "DNSSEC: signed",
		"DNSKEY: 2 keys (1 key-signing), algorithms ECDSAP256SHA256", "DS: 1 records", "validated the answer (AD flag set)",
		"[medium] only one name server", "[high] the SPF record ends in +all", "[low] the DMARC policy is p=none", "signature over the DNSKEY set expires within 3 days"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestNetProbeDNSFlagsBrokenAndWeakDNSSEC(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	base := func() *fakeDNS {
		return &fakeDNS{answers: map[string][]dnsmessage.Resource{"example.test/6": {soaRR()}}}
	}
	cases := []struct {
		name string
		set  func(*fakeDNS)
		want []string
	}{
		{"ds without dnskey", func(f *fakeDNS) {
			f.answers["example.test/43"] = []dnsmessage.Resource{rawRR("example.test", dnsTypeDS, []byte{0, 1, 8, 2, 9})}
		},
			[]string{"DNSSEC: broken", "[high] the parent publishes a DS record but the zone has no DNSKEY"}},
		{"dnskey without ds", func(f *fakeDNS) {
			f.answers["example.test/48"] = []dnsmessage.Resource{rawRR("example.test", dnsTypeDNSKEY, dnskeyData(257, 8))}
		},
			[]string{"signed but has no DS record", "[medium] the zone is signed but the parent has no DS record", "did not set the AD flag"}},
		{"weak algorithm & sha1 ds & expired", func(f *fakeDNS) {
			f.answers["example.test/48"] = []dnsmessage.Resource{rawRR("example.test", dnsTypeDNSKEY, dnskeyData(257, 5)), rawRR("example.test", dnsTypeRRSIG, rrsigData(dnsTypeDNSKEY, 5, now.Add(-time.Hour)))}
			f.answers["example.test/43"] = []dnsmessage.Resource{rawRR("example.test", dnsTypeDS, []byte{0, 1, 5, 1, 9})}
		}, []string{"[medium] a DNSKEY uses RSASHA1", "[medium] every DS record uses the SHA-1 digest type", "[high] the signature over the DNSKEY set has expired"}},
		{"unsigned", func(f *fakeDNS) {}, []string{"DNSSEC: not signed", "[low] DNSSEC is not enabled"}},
	}
	for _, c := range cases {
		f := base()
		c.set(f)
		out, err := runProbe(t, dnsTool(t, f), `{"check":"dns","target":"example.test"}`)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: output lacks %q:\n%s", c.name, want, out)
			}
		}
	}
}

func TestNetProbeDNSNonexistentDomainAndUnreachableResolver(t *testing.T) {
	f := &fakeDNS{rcode: map[string]dnsmessage.RCode{"example.test/6": dnsmessage.RCodeNameError}}
	out, err := runProbe(t, dnsTool(t, f), `{"check":"dns","target":"example.test"}`)
	if err != nil || !strings.Contains(out, "does not exist (NXDOMAIN)") {
		t.Fatalf("NXDOMAIN: %v\n%s", err, out)
	}
	pt := probeTool(t, "example.test")
	pt.sysDNS = func() (string, error) { return "", ErrNetProbeNoResolver }
	if _, err := runProbe(t, pt, `{"check":"dns","target":"example.test"}`); !errors.Is(err, ErrNetProbeNoResolver) {
		t.Fatalf("no resolver: %v", err)
	}
	pt.sysDNS = func() (string, error) { return "127.0.0.1:1", nil }
	pt.dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }
	if _, err := runProbe(t, pt, `{"check":"dns","target":"example.test"}`); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("an unreachable resolver: %v", err)
	}
}

func TestNetProbeDNSFallsBackToTCPWhenTheReplyIsTruncated(t *testing.T) {
	f := &fakeDNS{truncated: true, answers: map[string][]dnsmessage.Resource{"example.test/6": {soaRR()}}}
	out, err := runProbe(t, dnsTool(t, f), `{"check":"dns","target":"example.test"}`)
	if err != nil || !strings.Contains(out, "SOA: primary ns1.example.test.") {
		t.Fatalf("truncated reply: %v\n%s", err, out)
	}
}

func TestNetProbeUsesTheUserResolverNotTheModelsChoice(t *testing.T) {
	f := &fakeDNS{answers: map[string][]dnsmessage.Resource{"example.test/6": {soaRR()}}}
	addr := f.serve(t)
	pt := probeTool(t, "example.test")
	pt.ep.Resolver = func() string { return addr }
	pt.sysDNS = func() (string, error) {
		t.Error("the system resolver was used although the user set one")
		return "", nil
	}
	if out, err := runProbe(t, pt, `{"check":"dns","target":"example.test"}`); err != nil || !strings.Contains(out, "via resolver "+addr) {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := NormalizeResolver("dns.example"); err == nil {
		t.Error("a resolver given by name must be refused")
	}
	for in, want := range map[string]string{"": "", "9.9.9.9": "9.9.9.9:53", "9.9.9.9:5353": "9.9.9.9:5353", "[2001:db8::1]:53": "[2001:db8::1]:53"} {
		if got, err := NormalizeResolver(in); err != nil || got != want {
			t.Errorf("NormalizeResolver(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestNetProbeTLSGroupsWeakSuitesBySeverity(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}}
	srv.StartTLS()
	defer srv.Close()
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	out, err := runProbe(t, probeTool(t, "127.0.0.1"), `{"check":"tls","target":"127.0.0.1","port":`+p+`}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n", "TLS_RSA_WITH_AES_128_GCM_SHA256  (no forward secrecy)", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256  (weak)",
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA  (broken)", "[high] TLS 1.2 accepts broken suites (RC4 or 3DES) (1)", "[medium] TLS 1.2 accepts suites with no forward secrecy (1)",
		"[low] TLS 1.2 accepts suites the Go crypto library classes as insecure (1)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "[high] TLS 1.2 accepts") != 1 {
		t.Errorf("each class should give one finding, not one per suite:\n%s", out)
	}
}

func TestNetProbeDNSNullMXIsNotAMailServer(t *testing.T) {
	f := &fakeDNS{answers: map[string][]dnsmessage.Resource{"example.test/6": {soaRR()},
		"example.test/15": {dnsRR("example.test", &dnsmessage.MXResource{Pref: 0, MX: dnsmessage.MustNewName(".")})}}}
	out, err := runProbe(t, dnsTool(t, f), `{"check":"dns","target":"example.test"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "MX: null MX") || strings.Contains(out, "receives mail") {
		t.Errorf("a null MX must read as a domain that takes no mail:\n%s", out)
	}
}

// A validating resolver answers SERVFAIL for a zone whose DNSSEC fails. That is a
// refusal, not an empty zone, so the report may not say "no records" or "no DNSKEY".
func TestNetProbeDNSServfailIsRefusalNotAnEmptyZone(t *testing.T) {
	sf := dnsmessage.RCodeServerFailure
	f := &fakeDNS{
		answers: map[string][]dnsmessage.Resource{"example.test/43": {rawRR("example.test", dnsTypeDS, []byte{0x30, 0x39, 13, 2, 1, 2, 3, 4})}},
		rcode:   map[string]dnsmessage.RCode{"example.test/6": sf, "example.test/2": sf, "example.test/48": sf},
	}
	out, err := runProbe(t, dnsTool(t, f), `{"check":"dns","target":"example.test"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"answered SERVFAIL for the zone's SOA", "[high] the parent publishes a DS record & the resolver refuses to answer", "cannot confirm the cause"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, banned := range []string{"no DNSKEY", "NS (0)", "not signed"} {
		if strings.Contains(out, banned) {
			t.Errorf("a refusal was reported as %q:\n%s", banned, out)
		}
	}
}

func TestNetProbeDNSServfailWithoutADSNamesNoDNSSECCause(t *testing.T) {
	f := &fakeDNS{rcode: map[string]dnsmessage.RCode{"example.test/6": dnsmessage.RCodeServerFailure}}
	out, err := runProbe(t, dnsTool(t, f), `{"check":"dns","target":"example.test"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "[medium] the resolver refuses to answer for the zone") || strings.Contains(out, "DNSSEC validation fails") {
		t.Errorf("without a DS record the report must not blame DNSSEC:\n%s", out)
	}
}

// One failed lookup inside an otherwise good answer must not turn into a claim
// about the zone: a failed DNSKEY lookup is "unknown", never "not signed".
func TestNetProbeDNSFailedDNSKEYLookupIsUnknownNotUnsigned(t *testing.T) {
	f := &fakeDNS{
		answers: map[string][]dnsmessage.Resource{"example.test/6": {soaRR()}},
		rcode:   map[string]dnsmessage.RCode{"example.test/48": dnsmessage.RCodeServerFailure},
	}
	out, err := runProbe(t, dnsTool(t, f), `{"check":"dns","target":"example.test"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "DNSSEC: unknown") || strings.Contains(out, "not signed") || !strings.Contains(out, "[info] the DNSKEY lookup for example.test returned SERVFAIL") {
		t.Errorf("a failed DNSKEY lookup was judged:\n%s", out)
	}
}
