package secrets

import (
	"strings"
	"testing"
)

func TestEgressRedactorDeterministicAndComprehensive(t *testing.T) {
	r := NewEgressRedactor(true, EgressRedactionOptions{})

	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	gh := "ghp_1234567890abcdefghijklmnopqrstuv"
	aws := "AKIAIOSFODNN7EXAMPLE"
	sk := "sk-proj-1234567890abcdef123456"
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestkeymaterial\n-----END RSA PRIVATE KEY-----"
	url := "https://admin:s3cr3tPass!@db.internal:5432/prod"
	kv := "db_password=SuperSecretValue99"

	input := strings.Join([]string{
		"jwt1=" + jwt,
		"jwt2=" + jwt,
		"gh=" + gh,
		"aws=" + aws,
		"sk=" + sk,
		pem,
		url,
		kv,
		"Authorization: Bearer abcdef1234567890abcdef",
	}, "\n")

	out, n := r.Redact(input)
	if n < 9 {
		t.Fatalf("expected at least 9 redactions, got %d\n%s", n, out)
	}
	for _, raw := range []string{jwt, gh, aws, sk, "MIIEpAIBAAKCAQEAtestkeymaterial", "s3cr3tPass!", "SuperSecretValue99", "abcdef1234567890abcdef"} {
		if strings.Contains(out, raw) {
			t.Errorf("raw secret %q leaked into redacted output:\n%s", raw, out)
		}
	}
	// Deterministic correlation: both occurrences of the same JWT get [REDACTED:JWT:1].
	if strings.Count(out, "[REDACTED:JWT:1]") != 2 {
		t.Errorf("expected deterministic placeholder [REDACTED:JWT:1] twice, got:\n%s", out)
	}
	if !strings.Contains(out, "[REDACTED:PRIVKEY:1]") {
		t.Errorf("missing PRIVKEY placeholder:\n%s", out)
	}
}

func TestEgressRedactorOptionalMaskingAndToggle(t *testing.T) {
	r := NewEgressRedactor(false, EgressRedactionOptions{MaskPrivateIPs: true, MaskEmails: true})
	sample := "alice@corp.example connected from 10.24.0.15 to 192.168.1.50 and 8.8.8.8"

	out, n := r.Redact(sample)
	if n != 0 || out != sample {
		t.Fatalf("disabled redactor modified output: n=%d out=%q", n, out)
	}

	r.SetEnabled(true)
	out, n = r.Redact(sample)
	if n != 3 {
		t.Fatalf("expected 3 redactions (1 email + 2 private IPs), got %d: %q", n, out)
	}
	if strings.Contains(out, "alice@corp.example") || strings.Contains(out, "10.24.0.15") || strings.Contains(out, "192.168.1.50") {
		t.Errorf("PII/private IP leaked: %q", out)
	}
	if !strings.Contains(out, "8.8.8.8") {
		t.Errorf("public IP 8.8.8.8 should not be masked: %q", out)
	}
	if r.Count() != 3 {
		t.Errorf("Count() = %d, want 3", r.Count())
	}
}
