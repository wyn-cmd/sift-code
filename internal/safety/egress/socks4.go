package egress

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// socks4DialTimeout is short, not dialTimeout's 30s: nmap reads a reply that
// takes longer than its own round-trip expectation as "filtered", the same
// as a direct connect scan against a host that drops traffic silently. A
// slow reply here must still read as unresponsive, not as a wrong answer.
const socks4DialTimeout = 6 * time.Second

const (
	socks4Version  = 0x04
	socks4Connect  = 0x01
	socks4Granted  = 0x5a
	socks4Rejected = 0x5b
	socks4MaxUser  = 255
)

var errSocks4Malformed = errors.New("egress: malformed SOCKS4 request")

// Socks4Proxy is a loopback SOCKS4 proxy for nmap_scan alone: nmap's
// --proxies tunnels only -sT through SOCKS4/HTTP, carrying just a raw IP and
// port, so unlike Proxy this decides purely by literal address, never a name.
// One instance serves one scan: nmap accepts no userinfo in a --proxies URL,
// so there is no per-command token, and Close ends the only command there was.
type Socks4Proxy struct {
	policy Policy
	dial   func(network, addr string) (net.Conn, error)

	ln      net.Listener
	mu      sync.Mutex
	socket  string
	denials []Denial
}

// StartSocks4 listens on an ephemeral loopback port and serves SOCKS4 CONNECT
// requests until Close, admitting only what policy allows.
func StartSocks4(policy Policy) (*Socks4Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Socks4Proxy{
		policy: policy,
		dial:   func(network, addr string) (net.Conn, error) { return net.DialTimeout(network, addr, socks4DialTimeout) },
		ln:     ln,
	}
	go p.serve(ln)
	return p, nil
}

func (p *Socks4Proxy) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

// Addr is the host:port a client is pointed at.
func (p *Socks4Proxy) Addr() string { return p.ln.Addr().String() }

// Port is the loopback port the OS sandbox leaves open.
func (p *Socks4Proxy) Port() int { return p.ln.Addr().(*net.TCPAddr).Port }

// ListenUnix also serves on a Unix socket at path, for a sandbox whose own
// network namespace reaches this host only through its egress bridge. Only
// this user may connect to it. Mirrors Proxy.ListenUnix.
func (p *Socks4Proxy) ListenUnix(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	p.mu.Lock()
	p.socket = path
	p.mu.Unlock()
	go p.serve(ln)
	return nil
}

// SocketPath is where ListenUnix serves, or "".
func (p *Socks4Proxy) SocketPath() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.socket
}

// Env satisfies sandbox.EgressRoute. nmap reaches this proxy through its own
// --proxies argument, never through an env-configured client.
func (p *Socks4Proxy) Env(string) []string { return nil }

// Ask satisfies sandbox.EgressRoute. nmap_scan's targets are all vetted
// before the sandboxed run starts, so this proxy never has an out-of-list
// host to put to a person; it only ever refuses one.
func (p *Socks4Proxy) Ask(string, func(host string) (bool, error)) {}

// Refusals satisfies sandbox.EgressRoute; token is unused, see the type doc.
func (p *Socks4Proxy) Refusals(string) []string {
	p.mu.Lock()
	denials := p.denials
	p.denials = nil
	p.mu.Unlock()
	out := make([]string, 0, len(denials))
	for _, d := range denials {
		out = append(out, d.Host+" ("+string(d.Reason)+")")
	}
	return out
}

// Close stops the listener(s); a connection already relaying is left to finish.
func (p *Socks4Proxy) Close() error {
	err := p.ln.Close()
	if socket := p.SocketPath(); socket != "" {
		_ = os.Remove(socket)
	}
	return err
}

func (p *Socks4Proxy) record(host string, reason Reason) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.denials {
		if d.Host == host && d.Reason == reason {
			return
		}
	}
	if len(p.denials) < maxDenialsPerCmd {
		p.denials = append(p.denials, Denial{Host: host, Reason: reason})
	}
}

// socks4Request is a parsed CONNECT request; raw keeps its port and address
// bytes so the reply can echo them back unchanged, as real SOCKS4 servers do.
type socks4Request struct {
	ip  net.IP
	raw [8]byte
}

// readSocks4Request reads one CONNECT request and discards its userid field;
// nmap's --proxies parser refuses userinfo in the URL, so there is never one
// to read. SOCKS4a (a hostname placeholder) is refused: every caller here
// runs nmap with -n, so resolving a hostname would name an address this
// proxy never vetted.
func readSocks4Request(c net.Conn) (socks4Request, error) {
	var raw [8]byte
	if _, err := io.ReadFull(c, raw[:]); err != nil {
		return socks4Request{}, err
	}
	if raw[0] != socks4Version || raw[1] != socks4Connect {
		return socks4Request{}, errSocks4Malformed
	}
	ip := net.IPv4(raw[4], raw[5], raw[6], raw[7])
	if raw[4] == 0 && raw[5] == 0 && raw[6] == 0 && raw[7] != 0 {
		return socks4Request{}, errSocks4Malformed
	}
	for i := 0; ; i++ {
		if i > socks4MaxUser {
			return socks4Request{}, errSocks4Malformed
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return socks4Request{}, err
		}
		if b[0] == 0 {
			break
		}
	}
	return socks4Request{ip: ip, raw: raw}, nil
}

func socks4Reply(code byte, req socks4Request) []byte {
	return []byte{0x00, code, req.raw[2], req.raw[3], req.raw[4], req.raw[5], req.raw[6], req.raw[7]}
}

func (p *Socks4Proxy) handle(c net.Conn) {
	defer c.Close()
	req, err := readSocks4Request(c)
	if err != nil {
		return
	}
	host := req.ip.String()
	if reason := p.policy.Decide(host); reason != "" {
		p.record(host, reason)
		_, _ = c.Write(socks4Reply(socks4Rejected, req))
		return
	}
	port := binary.BigEndian.Uint16(req.raw[2:4])
	remote, err := p.dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		// A dial failure against an in-policy target is the scan's own
		// result (closed or filtered), never a policy refusal: it must not
		// be recorded as a Denial.
		_, _ = c.Write(socks4Reply(socks4Rejected, req))
		return
	}
	defer remote.Close()
	if _, err := c.Write(socks4Reply(socks4Granted, req)); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); halfCopy(remote, c) }()
	halfCopy(c, remote)
	wg.Wait()
}

// halfCopy copies until src ends and then closes dst's write side, so a peer
// that has finished sending still receives the rest of the reply.
func halfCopy(dst, src net.Conn) {
	_, _ = io.Copy(dst, src)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
