package sift

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestOsintParseRDAPSummary(t *testing.T) {
	body := []byte(`{
		"handle": "EXAMPLE-1",
		"ldhName": "EXAMPLE.COM",
		"status": ["client transfer prohibited"],
		"events": [
			{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
			{"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"}
		],
		"nameservers": [{"ldhName": "NS2.EXAMPLE.COM"}, {"ldhName": "NS1.EXAMPLE.COM"}],
		"entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]]}]
	}`)
	out, err := parseRDAPSummary("domain", "example.com", body)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EXAMPLE.COM", "ns1.example.com, ns2.example.com", "Example Registrar Inc.", "1995-08-14"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOsintParseCTSummary(t *testing.T) {
	body := []byte(`[
		{"issuer_name": "C=US, O=Let's Encrypt, CN=R10", "name_value": "*.example.com\napi.example.com\nevil.other.org", "not_after": "2027-01-01T00:00:00"},
		{"issuer_name": "C=US, O=Let's Encrypt, CN=R10", "name_value": "api.example.com\nauth.example.com", "not_after": "2027-06-01T00:00:00"}
	]`)
	out, err := parseCTSummary("example.com", body, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 certificates, 3 unique names (1 wildcards)", "api.example.com (certs=2)", "auth.example.com (certs=1)", "*.example.com (certs=1)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "evil.other.org") {
		t.Errorf("out-of-domain SAN leaked into summary:\n%s", out)
	}
}

func TestOsintParseWaybackSummary(t *testing.T) {
	body := []byte(`[
		["original","statuscode","mimetype","timestamp"],
		["https://api.example.com/v1/openapi.json","200","application/json","20250101000000"],
		["https://www.example.com/about","200","text/html","20250102000000"]
	]`)
	out, err := parseWaybackSummary("example.com", body, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 archived URLs across 2 hosts", "api.example.com/v1/openapi.json", "interesting paths/extensions"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOsintEmailPostureSPFAndDMARC(t *testing.T) {
	tool := &osintLookupTool{
		txtLookup: func(_ context.Context, name string) ([]string, error) {
			switch name {
			case "example.com":
				return []string{"v=spf1 include:_spf1.example.com include:dangling.example.net a mx ptr ~all"}, nil
			case "_spf1.example.com":
				return []string{"v=spf1 a:m1 a:m2 a:m3 a:m4 a:m5 a:m6 a:m7 a:m8 ~all"}, nil
			case "dangling.example.net":
				return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
			case "_dmarc.example.com":
				return []string{"v=DMARC1; p=none; pct=50; adkim=r; aspf=r"}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		},
		caaLookup: func(_ context.Context, _ string) ([]string, error) {
			return []string{`0 issue "letsencrypt.org"`}, nil
		},
	}
	out, err := tool.runEmailPosture(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"13/10", "exceeds RFC 7208 limit", "dangling include", "deprecated ptr", "p=none", "pct=50", "letsencrypt.org"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestOsintClassifyRDAPTarget(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"example.com", "domain", true},
		{"198.51.100.1", "ip", true},
		{"AS13335", "autnum", true},
		{"0.0.0.0", "", false},
		{"not a target", "", false},
	}
	for _, tc := range cases {
		got, err := classifyRDAPTarget(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("classifyRDAPTarget(%q) = (%q, %v), want (%q, ok=%v)", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

func TestOsintSPFRedirectAndLoop(t *testing.T) {
	records := map[string]string{
		"_spf.example.com": "v=spf1 a mx include:example.com -all",
		"loop.example.com": "v=spf1 redirect=loop.example.com",
	}
	tool := &osintLookupTool{txtLookup: func(_ context.Context, name string) ([]string, error) {
		if r, ok := records[name]; ok {
			return []string{r}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}}
	for _, tc := range []struct {
		record    string
		lookups   int
		qualifier string
	}{
		{"v=spf1 redirect=_spf.example.com", 4, "-all"},
		{"v=spf1 redirect=missing.example.com", 1, "redirect=missing.example.com"},
		{"v=spf1 include:_spf.example.com. ip4:192.0.2.0/24 ?all", 4, "?all"},
		{"v=spf1 include:loop.example.com exists:%{i}.example.com ~all", 3, "~all"},
	} {
		n, _, q := tool.countSPFLookups(context.Background(), "example.com", tc.record, 0, map[string]bool{"example.com": true})
		if n != tc.lookups || q != tc.qualifier {
			t.Errorf("%s = %d %q, want %d %q", tc.record, n, q, tc.lookups, tc.qualifier)
		}
	}
}
