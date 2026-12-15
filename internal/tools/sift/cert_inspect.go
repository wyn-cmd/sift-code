package sift

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// certInspectTool reads X.509 certificates from a workspace file (PEM bundle or
// one DER certificate) & reports what an auditor checks. It never connects anywhere.
type certInspectTool struct {
	root string
	now  func() time.Time
}

func newCertInspectTool(root string) *certInspectTool {
	return &certInspectTool{root: root, now: time.Now}
}

func (t *certInspectTool) Name() string   { return "cert_inspect" }
func (t *certInspectTool) ReadOnly() bool { return true }
func (t *certInspectTool) Description() string {
	return "Inspect X.509 certificates in a workspace file (a PEM bundle or a DER certificate), offline. Reports subject, issuer, validity and days to expiry, SANs, key type and size, signature algorithm, CA and key-usage flags, SHA-256 fingerprint, how the certificates in the file chain together, and findings: expired or soon-to-expire, weak signature (MD5, SHA-1), RSA below 2048 bits, no SAN, a long-lived TLS leaf, self-signed leaf, wildcard. It does not contact any server and does not validate against a trust store; private keys in the file are ignored."
}
func (t *certInspectTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative PEM or DER certificate file." },
    "as_of": { "type": "string", "description": "RFC 3339 time to judge validity at (default now)." },
    "warn_days": { "type": "integer", "description": "Flag certificates expiring within this many days (default 30, max 365)." }
  }
}`)
}

const certMaxBytes = 4 << 20

func (t *certInspectTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Path     string `json:"path"`
		AsOf     string `json:"as_of"`
		WarnDays int    `json:"warn_days"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("cert_inspect: invalid args: %w", err)
	}
	rel, err := scannerHost{root: t.root}.confine(a.Path, "")
	if err != nil || strings.TrimSpace(a.Path) == "" {
		return "", fmt.Errorf("cert_inspect: path: %w", orMissing(err))
	}
	at := t.now()
	if strings.TrimSpace(a.AsOf) != "" {
		if at, err = time.Parse(time.RFC3339, strings.TrimSpace(a.AsOf)); err != nil {
			return "", fmt.Errorf("cert_inspect: as_of must be RFC 3339: %w", err)
		}
	}
	data, err := os.ReadFile(filepath.Join(t.root, rel))
	if err != nil {
		return "", fmt.Errorf("cert_inspect: %w", err)
	}
	if len(data) > certMaxBytes {
		return "", fmt.Errorf("cert_inspect: %s is larger than %d bytes", rel, certMaxBytes)
	}
	certs, skipped := parseCerts(data)
	if len(certs) == 0 {
		return "", fmt.Errorf("cert_inspect: no certificate found in %s (%d other PEM blocks skipped)", rel, skipped)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "cert_inspect: %s, %d certificates, judged at %s\n", filepath.ToSlash(rel), len(certs), at.UTC().Format("2006-01-02"))
	if skipped > 0 {
		fmt.Fprintf(&b, "(%d non-certificate PEM blocks, such as private keys, were ignored)\n", skipped)
	}
	warn := clampCount(a.WarnDays, 30, 365)
	for i, c := range certs {
		renderCert(&b, i+1, c, at, warn)
	}
	renderChain(&b, certs)
	return capRender(b.String()), nil
}

// parseCerts returns the certificates in PEM or DER form, & the count of PEM
// blocks it skipped. Private keys are never decoded.
func parseCerts(data []byte) ([]*x509.Certificate, int) {
	var certs []*x509.Certificate
	skipped := 0
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
			skipped++
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, c)
		} else {
			skipped++
		}
	}
	if len(certs) == 0 {
		if c, err := x509.ParseCertificate(data); err == nil {
			certs = append(certs, c)
		}
	}
	return certs, skipped
}

func renderCert(b *strings.Builder, n int, c *x509.Certificate, at time.Time, warnDays int) {
	sum := sha256.Sum256(c.Raw)
	fmt.Fprintf(b, "\n[%d] subject: %s\n    issuer:  %s\n", n, c.Subject, c.Issuer)
	fmt.Fprintf(b, "    valid:   %s to %s (%s)\n", c.NotBefore.UTC().Format("2006-01-02"), c.NotAfter.UTC().Format("2006-01-02"), expiryText(c, at))
	if sans := certNames(c); len(sans) > 0 {
		fmt.Fprintf(b, "    SANs:    %s\n", strings.Join(capList(sans, 20), ", "))
	}
	fmt.Fprintf(b, "    key:     %s, signature %s\n", certKey(c), c.SignatureAlgorithm)
	fmt.Fprintf(b, "    role:    %s\n", certRole(c))
	fmt.Fprintf(b, "    sha256:  %s\n", hex.EncodeToString(sum[:]))
	for _, f := range certFindings(c, at, warnDays) {
		fmt.Fprintf(b, "    FINDING: %s\n", f)
	}
}

func expiryText(c *x509.Certificate, at time.Time) string {
	switch {
	case at.Before(c.NotBefore):
		return fmt.Sprintf("not yet valid, starts in %d days", int(c.NotBefore.Sub(at).Hours()/24)+1)
	case at.After(c.NotAfter):
		return fmt.Sprintf("EXPIRED %d days ago", int(at.Sub(c.NotAfter).Hours()/24))
	}
	return fmt.Sprintf("%d days left", int(c.NotAfter.Sub(at).Hours()/24))
}

func certNames(c *x509.Certificate) []string {
	var out []string
	out = append(out, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	out = append(out, c.EmailAddresses...)
	for _, u := range c.URIs {
		out = append(out, u.String())
	}
	return out
}

func certKey(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func certRole(c *x509.Certificate) string {
	var parts []string
	switch {
	case c.IsCA:
		parts = append(parts, "CA")
		if c.MaxPathLen > 0 || c.MaxPathLenZero {
			parts = append(parts, fmt.Sprintf("path length %d", c.MaxPathLen))
		}
	default:
		parts = append(parts, "end entity")
	}
	if isSelfSigned(c) {
		parts = append(parts, "self-signed")
	}
	if c.KeyUsage != 0 {
		parts = append(parts, "key usage "+strings.Join(keyUsages(c.KeyUsage), "+"))
	}
	for _, e := range c.ExtKeyUsage {
		parts = append(parts, ekuName(e))
	}
	return strings.Join(parts, ", ")
}

// signedBy checks c's signature against p's key only, so a legacy or end-entity
// issuer without the CA bit still shows as the signer.
func signedBy(c, p *x509.Certificate) bool {
	return p.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func isSelfSigned(c *x509.Certificate) bool {
	return string(c.RawSubject) == string(c.RawIssuer) && signedBy(c, c)
}

func keyUsages(u x509.KeyUsage) []string {
	var out []string
	for _, k := range []struct {
		bit  x509.KeyUsage
		name string
	}{{x509.KeyUsageDigitalSignature, "digitalSignature"}, {x509.KeyUsageKeyEncipherment, "keyEncipherment"}, {x509.KeyUsageCertSign, "keyCertSign"}, {x509.KeyUsageCRLSign, "cRLSign"}} {
		if u&k.bit != 0 {
			out = append(out, k.name)
		}
	}
	return out
}

func ekuName(e x509.ExtKeyUsage) string {
	switch e {
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageCodeSigning:
		return "codeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "emailProtection"
	}
	return fmt.Sprintf("eku %d", int(e))
}

func certFindings(c *x509.Certificate, at time.Time, warnDays int) []string {
	var out []string
	switch {
	case at.After(c.NotAfter):
		out = append(out, "expired")
	case at.Before(c.NotBefore):
		out = append(out, "not yet valid")
	case c.NotAfter.Sub(at) < time.Duration(warnDays)*24*time.Hour:
		out = append(out, fmt.Sprintf("expires within %d days", warnDays))
	}
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		out = append(out, "weak signature algorithm "+c.SignatureAlgorithm.String())
	}
	if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
		out = append(out, fmt.Sprintf("RSA key of %d bits is below 2048", k.N.BitLen()))
	}
	if c.IsCA {
		return out
	}
	if len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 && len(c.URIs) == 0 && len(c.EmailAddresses) == 0 {
		out = append(out, "no subject alternative names; modern clients ignore the common name")
	}
	serverAuth := len(c.ExtKeyUsage) == 0
	for _, e := range c.ExtKeyUsage {
		serverAuth = serverAuth || e == x509.ExtKeyUsageServerAuth
	}
	if serverAuth && c.NotAfter.Sub(c.NotBefore) > 398*24*time.Hour {
		out = append(out, fmt.Sprintf("lifetime of %d days exceeds the 398 days public browsers accept", int(c.NotAfter.Sub(c.NotBefore).Hours()/24)))
	}
	if isSelfSigned(c) {
		out = append(out, "self-signed end-entity certificate: clients must be told to trust it explicitly")
	}
	for _, n := range c.DNSNames {
		if strings.HasPrefix(n, "*.") {
			out = append(out, "wildcard name "+n+": one key compromise exposes every subdomain")
			break
		}
	}
	return out
}

// renderChain says which certificate in the file signed which, so a missing
// intermediate or an out-of-order bundle is visible.
func renderChain(b *strings.Builder, certs []*x509.Certificate) {
	if len(certs) < 2 {
		return
	}
	b.WriteString("\nchain links within the file:\n")
	for i, c := range certs {
		signer := 0
		for j, p := range certs {
			if j != i && string(c.RawIssuer) == string(p.RawSubject) && signedBy(c, p) {
				signer = j + 1
				break
			}
		}
		switch {
		case isSelfSigned(c):
			fmt.Fprintf(b, "  [%d] is a self-signed root\n", i+1)
		case signer > 0:
			fmt.Fprintf(b, "  [%d] is signed by [%d]\n", i+1, signer)
		default:
			fmt.Fprintf(b, "  [%d] issuer is not in this file (a missing intermediate, or the root is not bundled)\n", i+1)
		}
	}
}
