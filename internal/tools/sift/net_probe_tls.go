package sift

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

const netProbeMaxHandshakes = 80

var tlsVersions = []struct {
	id   uint16
	name string
}{{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}, {tls.VersionTLS12, "TLS 1.2"}, {tls.VersionTLS13, "TLS 1.3"}}

// tlsHandshake offers exactly one protocol version (and, below 1.3, only the
// given suites) & reports what the server chose. Certificates are collected, not
// trusted: the caller judges the chain.
func (t *netProbeTool) tlsHandshake(ctx context.Context, addr, host string, version uint16, suites []uint16) (tls.ConnectionState, error) {
	conn, err := t.dial(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	cfg := &tls.Config{MinVersion: version, MaxVersion: version, CipherSuites: suites, NextProtos: []string{"h2", "http/1.1"},
		InsecureSkipVerify: true} //nolint:gosec // inspecting the server, not trusting it; the chain is judged separately
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	c := tls.Client(conn, cfg)
	hctx, cancel := context.WithTimeout(ctx, netProbeStep)
	defer cancel()
	if err := c.HandshakeContext(hctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return c.ConnectionState(), nil
}

func suitesFor(version uint16) []uint16 {
	var ids []uint16
	for _, s := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		if slices.Contains(s.SupportedVersions, version) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

var brokenSuites = []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}

var noForwardSecrecySuites = []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA256, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384}

// Suite classes, worst first: indexes into suiteSeverity & suiteReason.
const (
	suiteBroken = iota
	suiteNoForwardSecrecy
	suiteWeak
)

var (
	suiteSeverity = [3]string{"high", "medium", "low"}
	suiteReason   = [3]string{"broken suites (RC4 or 3DES)", "suites with no forward secrecy", "suites the Go crypto library classes as insecure"}
)

// suiteClass is -1 for a suite with no known weakness.
func suiteClass(id uint16) int {
	switch {
	case slices.Contains(brokenSuites, id):
		return suiteBroken
	case slices.Contains(noForwardSecrecySuites, id):
		return suiteNoForwardSecrecy
	case insecureSuite(id):
		return suiteWeak
	}
	return -1
}

func suiteNote(class int) string {
	return map[int]string{suiteBroken: "  (broken)", suiteNoForwardSecrecy: "  (no forward secrecy)", suiteWeak: "  (weak)"}[class]
}

func nameList(ids []uint16) string {
	var names []string
	for _, id := range ids[:min(len(ids), 3)] {
		names = append(names, tls.CipherSuiteName(id))
	}
	if len(ids) > 3 {
		names = append(names, fmt.Sprintf("and %d more", len(ids)-3))
	}
	return strings.Join(names, ", ")
}

func insecureSuite(id uint16) bool {
	return slices.ContainsFunc(tls.InsecureCipherSuites(), func(s *tls.CipherSuite) bool { return s.ID == id })
}

type tlsVersionResult struct {
	name     string
	accepted []uint16
	state    tls.ConnectionState
}

func (t *netProbeTool) tlsCheck(ctx context.Context, host string, ip net.IP, port int, pace *pacer) (string, error) {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	var results []tlsVersionResult
	handshakes := 0
	step := func(version uint16, suites []uint16) (tls.ConnectionState, error) {
		handshakes++
		if err := pace.wait(ctx); err != nil {
			return tls.ConnectionState{}, err
		}
		return t.tlsHandshake(ctx, addr, host, version, suites)
	}
	for _, v := range tlsVersions {
		res := tlsVersionResult{name: v.name}
		remaining := suitesFor(v.id)
		if v.id == tls.VersionTLS13 {
			remaining = nil
		}
		for handshakes < netProbeMaxHandshakes {
			state, err := step(v.id, remaining)
			if err != nil {
				if ctx.Err() != nil {
					return "", ctx.Err()
				}
				break
			}
			res.accepted, res.state = append(res.accepted, state.CipherSuite), state
			if v.id == tls.VersionTLS13 {
				break
			}
			remaining = slices.DeleteFunc(slices.Clone(remaining), func(id uint16) bool { return id == state.CipherSuite })
		}
		results = append(results, res)
	}
	if !slices.ContainsFunc(results, func(r tlsVersionResult) bool { return len(r.accepted) > 0 }) {
		return "", fmt.Errorf("%s did not complete a TLS handshake on port %d with any version", host, port)
	}
	return t.renderTLS(host, ip, port, results, handshakes), nil
}

func (t *netProbeTool) renderTLS(host string, ip net.IP, port int, results []tlsVersionResult, handshakes int) string {
	var b strings.Builder
	var findings []string
	fmt.Fprintf(&b, "tls_check %s:%d (%s), %d handshakes\n\nProtocol versions:\n", host, port, ip, handshakes)
	var best *tlsVersionResult
	for i := range results {
		r := &results[i]
		if len(r.accepted) == 0 {
			fmt.Fprintf(&b, "  %s: not accepted\n", r.name)
			continue
		}
		best = r
		fmt.Fprintf(&b, "  %s: accepted\n", r.name)
		var weak [3][]uint16
		for _, id := range r.accepted {
			class := suiteClass(id)
			if class >= 0 {
				weak[class] = append(weak[class], id)
			}
			fmt.Fprintf(&b, "    %s%s\n", tls.CipherSuiteName(id), suiteNote(class))
		}
		for class, ids := range weak {
			if len(ids) > 0 {
				findings = append(findings, fmt.Sprintf("[%s] %s accepts %s (%d): %s", suiteSeverity[class], r.name, suiteReason[class], len(ids), nameList(ids)))
			}
		}
		if r.name == "TLS 1.3" {
			b.WriteString("    (TLS 1.3 suites are fixed; only the negotiated one is shown)\n")
		}
	}
	for _, r := range results[:2] {
		if len(r.accepted) > 0 {
			findings = append(findings, fmt.Sprintf("[medium] %s is enabled; it is deprecated (RFC 8996)", r.name))
		}
	}
	if len(results[3].accepted) == 0 {
		findings = append(findings, "[low] TLS 1.3 is not offered")
	}
	if len(results[2].accepted) == 0 && len(results[3].accepted) == 0 {
		findings = append(findings, "[high] neither TLS 1.2 nor TLS 1.3 is offered")
	}
	if best != nil {
		st := best.state
		fmt.Fprintf(&b, "\nBest handshake (%s, %s): ALPN %s, OCSP staple %s\n", best.name, tls.CipherSuiteName(st.CipherSuite), orNone(st.NegotiatedProtocol), map[bool]string{true: "present", false: "absent"}[len(st.OCSPResponse) > 0])
		findings = append(findings, t.judgeChain(&b, host, st.PeerCertificates)...)
	}
	joinFindings(&b, findings)
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// judgeChain verifies the chain against the system roots for host & prints it.
func (t *netProbeTool) judgeChain(b *strings.Builder, host string, chain []*x509.Certificate) []string {
	if len(chain) == 0 {
		return []string{"[high] the server sent no certificate"}
	}
	now := t.now()
	leaf := chain[0]
	pool := x509.NewCertPool()
	for _, c := range chain[1:] {
		pool.AddCert(c)
	}
	var findings []string
	_, err := leaf.Verify(x509.VerifyOptions{Intermediates: pool, CurrentTime: now})
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case err == nil:
		b.WriteString("Chain: trusted by this host's root store\n")
	case errors.As(err, &unknown):
		b.WriteString("Chain: NOT trusted (unknown or self-signed issuer)\n")
		findings = append(findings, "[high] the certificate chain is not trusted by this host's root store")
	case errors.As(err, &invalid):
		b.WriteString("Chain: NOT valid\n")
		findings = append(findings, fmt.Sprintf("[high] the certificate chain is not valid (reason %d)", invalid.Reason))
	default:
		b.WriteString("Chain: could not be verified\n")
		findings = append(findings, "[medium] the certificate chain could not be verified: "+oneLine(err.Error(), 160))
	}
	if err := leaf.VerifyHostname(host); err != nil {
		findings = append(findings, "[high] the certificate does not name "+host)
	}
	b.WriteString("\n")
	renderChain(b, chain[:min(len(chain), 5)])
	for _, f := range certFindings(leaf, now, 30) {
		findings = append(findings, "certificate: "+f)
	}
	return findings
}
