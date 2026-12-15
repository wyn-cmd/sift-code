package sift

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var certNow = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

func makeCert(t *testing.T, tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key, der
}

func certTemplate(serial int64, cn string, notBefore, notAfter time.Time) *x509.Certificate {
	return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: notBefore, NotAfter: notAfter, BasicConstraintsValid: true}
}

func TestCertInspectReportsChainAndFindings(t *testing.T) {
	root := workspace(t)
	caT := certTemplate(1, "Test Root CA", certNow.AddDate(-5, 0, 0), certNow.AddDate(5, 0, 0))
	caT.IsCA, caT.KeyUsage = true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
	ca, caKey, caDER := makeCert(t, caT, nil, nil)
	leafT := certTemplate(2, "leaf.example.com", certNow.AddDate(-2, 0, 0), certNow.AddDate(0, 0, 10))
	leafT.DNSNames = []string{"leaf.example.com", "*.example.com"}
	leafT.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	_, leafKey, leafDER := makeCert(t, leafT, ca, caKey)
	var bundle []byte
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	keyDER, _ := x509.MarshalECPrivateKey(leafKey)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	if err := os.WriteFile(filepath.Join(root, "bundle.pem"), bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	tool := newCertInspectTool(root)
	tool.now = func() time.Time { return certNow }
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"bundle.pem"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 certificates", "private keys, were ignored", "subject: CN=leaf.example.com", "10 days left", "SANs:    leaf.example.com, *.example.com",
		"ECDSA P-256", "FINDING: expires within 30 days", "FINDING: wildcard name *.example.com", "exceeds the 398 days",
		"role:    CA, self-signed, key usage keyCertSign+cRLSign", "[1] is signed by [2]", "[2] is a self-signed root"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Errorf("key material reached the output:\n%s", out)
	}
	late, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"bundle.pem","as_of":"2027-06-01T00:00:00Z"}`))
	if err != nil || !strings.Contains(late, "EXPIRED") || !strings.Contains(late, "FINDING: expired") {
		t.Errorf("as_of in the future: %v\n%s", err, late)
	}
}

func TestCertInspectReadsDERAndRefusesOtherFiles(t *testing.T) {
	root := workspace(t, "notes.txt")
	_, _, der := makeCert(t, certTemplate(7, "selfsigned.test", certNow.AddDate(0, -1, 0), certNow.AddDate(1, 0, 0)), nil, nil)
	if err := os.WriteFile(filepath.Join(root, "c.der"), der, 0o600); err != nil {
		t.Fatal(err)
	}
	tool := newCertInspectTool(root)
	tool.now = func() time.Time { return certNow }
	out, err := tool.Execute(context.Background(), json.RawMessage(`{"path":"c.der"}`))
	if err != nil || !strings.Contains(out, "self-signed end-entity") || !strings.Contains(out, "no subject alternative names") {
		t.Fatalf("DER: %v\n%s", err, out)
	}
	for _, p := range []string{"notes.txt", "../outside.pem", ""} {
		b, _ := json.Marshal(map[string]string{"path": p})
		if _, err := tool.Execute(context.Background(), b); err == nil {
			t.Errorf("%q must be refused", p)
		}
	}
}

func TestCertFindingsFlagWeakKeysAndSignatures(t *testing.T) {
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA, PublicKey: &weakKey.PublicKey, NotBefore: certNow.AddDate(-1, 0, 0), NotAfter: certNow.AddDate(1, 0, 0)}
	got := strings.Join(certFindings(c, certNow, 30), "|")
	for _, want := range []string{"weak signature algorithm SHA1-RSA", "RSA key of 1024 bits is below 2048"} {
		if !strings.Contains(got, want) {
			t.Errorf("findings lack %q: %s", want, got)
		}
	}
}
