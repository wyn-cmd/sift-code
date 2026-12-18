package sift

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type mitmCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	pemCert []byte
	mu      sync.Mutex
	leaves  map[string]*tls.Certificate
}

func newMITMCA() (*mitmCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sift-code Ephemeral MITM Proxy CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &mitmCA{cert: cert, key: key, pemCert: pemBytes, leaves: make(map[string]*tls.Certificate)}, nil
}

func (c *mitmCA) leafFor(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	c.mu.Lock()
	if leaf, ok := c.leaves[host]; ok {
		c.mu.Unlock()
		return leaf, nil
	}
	c.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{
		Certificate: [][]byte{der, c.cert.Raw},
		PrivateKey:  key,
	}
	c.mu.Lock()
	c.leaves[host] = leaf
	c.mu.Unlock()
	return leaf, nil
}

func formatRawHTTPRequest(method, reqURI, host string, headers http.Header, body []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, reqURI)
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	keys := make([]string, 0, len(headers))
	for k := range headers {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Proxy-Connection") || strings.EqualFold(k, "Proxy-Authorization") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range headers[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

func copyHeadersForUpstream(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Proxy-Connection") || strings.EqualFold(k, "Proxy-Authorization") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isSensitiveHeaderName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token":
		return true
	}
	for _, frag := range []string{"token", "secret", "cookie", "auth", "api-key", "apikey", "session"} {
		if strings.Contains(low, frag) {
			return true
		}
	}
	return false
}

func redactHTTPHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		if isSensitiveHeaderName(k) {
			out[k] = []string{"[REDACTED]"}
			continue
		}
		out[k] = slices.Clone(vals)
	}
	return out
}

func previewBody(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	truncated := false
	if len(b) > mitmBodyPreview {
		b = b[:mitmBodyPreview]
		truncated = true
	}
	if !isLikelyText(b) {
		return fmt.Sprintf("[binary %d bytes]", len(b))
	}
	s := strings.ToValidUTF8(string(b), "?")
	if truncated {
		s += "\n...[truncated]"
	}
	return s
}

func isLikelyText(b []byte) bool {
	sample := b
	if len(sample) > 512 {
		sample = sample[:512]
	}
	nonText := 0
	for _, c := range sample {
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			nonText++
		}
	}
	return nonText*10 <= len(sample)
}

func formatExchangeReport(ex mitmExchange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Exchange #%d (%s)\n", ex.ID, ex.Time)
	fmt.Fprintf(&b, "URL: %s %s\n", ex.Method, ex.URL)
	if ex.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", ex.Error)
	} else {
		fmt.Fprintf(&b, "Response: HTTP %d (%s, %d bytes, %d ms)\n", ex.Status, ex.Mime, ex.RespBytes, ex.Millis)
	}
	if ex.ReqFile != "" {
		fmt.Fprintf(&b, "Request file (host-side, unredacted): %s\n", ex.ReqFile)
	}
	writeHeaderSection(&b, "Request Headers (redacted)", ex.ReqHeaders)
	if ex.ReqBody != "" {
		fmt.Fprintf(&b, "\nRequest Body:\n%s\n", ex.ReqBody)
	}
	writeHeaderSection(&b, "Response Headers (redacted)", ex.RespHeaders)
	if ex.RespBody != "" {
		fmt.Fprintf(&b, "\nResponse Body:\n%s\n", ex.RespBody)
	}
	return b.String()
}

func writeHeaderSection(b *strings.Builder, title string, headers map[string][]string) {
	if len(headers) == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s:\n", title)
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range headers[k] {
			fmt.Fprintf(b, "  %s: %s\n", k, v)
		}
	}
}
