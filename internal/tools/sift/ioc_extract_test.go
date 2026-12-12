package sift

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func iocWorkspace(t *testing.T) string {
	t.Helper()
	root := testenv.TempDir(t)
	b, err := os.ReadFile(filepath.Join("testdata", "ioc", "report.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "report.txt"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestIOCExtractRefangsDedupesAndDefangs(t *testing.T) {
	root := iocWorkspace(t)
	out, err := newIOCExtractTool(root, IntelEndpoint{Dir: intelDir(t)}).Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"hxxps[://]evil-cdn[.]example[.]com/gate.php (x1, first report.txt:1)",
		"203[.]0[.]113[.]50 (x2, first report.txt:1)",
		"admin[@]badco[.]net",
		"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"d41d8cd98f00b204e9800998ecf8427e",
		"CVE-2021-44228 (x1, first report.txt:4) [KEV, ransomware; EPSS 0.97 p100]",
		"2001[:]db8[:]abcd[:][:]17",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"10[.]0[.]0[.]5", "readme[.]md", "run[.]py", "[:][:]1 ", "evil-cdn[.]example[.]com (x"} {
		if strings.Contains(out, not) {
			t.Fatalf("%q must not be reported:\n%s", not, out)
		}
	}
}

func TestIOCExtractCanReportPrivateAndRawValues(t *testing.T) {
	root := iocWorkspace(t)
	out, err := newIOCExtractTool(root, IntelEndpoint{}).Execute(context.Background(), json.RawMessage(`{"types":["ipv4"],"include_private":true,"defang":false}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "- 10.0.0.5 ") || !strings.Contains(out, "- 203.0.113.50 ") || strings.Contains(out, "sha256") {
		t.Fatalf("render:\n%s", out)
	}
	if _, err := newIOCExtractTool(root, IntelEndpoint{}).Execute(context.Background(), json.RawMessage(`{"path":"../"}`)); err == nil {
		t.Fatal("a path outside the workspace must be refused")
	}
}

func TestIOCIgnoresScopeOperatorsAndTimes(t *testing.T) {
	set := &iocSet{hits: map[string]*iocHit{}}
	set.scanLine("std::vector<int> v; Foo::bar(); at 10:22:33 the MAC aa:bb:cc:dd:ee:ff", "x:1")
	for k := range set.hits {
		if strings.HasPrefix(k, "ipv6") {
			t.Fatalf("false IPv6 %q", k)
		}
	}
}

func TestDefangRoundTrips(t *testing.T) {
	for kind, v := range map[string]string{"url": "https://a.example.org/x?y=1", "domain": "a.example.org", "ipv4": "198.51.100.7", "email": "x@example.org"} {
		if got := Refang(Defang(kind, v)); got != v {
			t.Errorf("%s: %q -> %q -> %q", kind, v, Defang(kind, v), got)
		}
	}
}
