package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildSearchsploitArgs(t *testing.T) {
	argv, label, err := buildSearchsploitArgs(searchsploitArgs{Query: "Apache 2.4.49", Exact: true, Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	if label != "Apache 2.4.49" || strings.Join(argv, " ") != "-j -e -s Apache 2.4.49" {
		t.Fatalf("got argv=%v label=%q", argv, label)
	}

	argv, label, err = buildSearchsploitArgs(searchsploitArgs{CVE: "cve-2021-41773"})
	if err != nil {
		t.Fatal(err)
	}
	if label != "CVE-2021-41773" || strings.Join(argv, " ") != "-j --cve 2021-41773" {
		t.Fatalf("got argv=%v label=%q", argv, label)
	}

	argv, label, err = buildSearchsploitArgs(searchsploitArgs{EdbID: 50383})
	if err != nil {
		t.Fatal(err)
	}
	if label != "EDB-50383" || strings.Join(argv, " ") != "-j 50383" {
		t.Fatalf("got argv=%v label=%q", argv, label)
	}

	if _, _, err := buildSearchsploitArgs(searchsploitArgs{}); err == nil {
		t.Fatal("expected error for empty args")
	}
	if _, _, err := buildSearchsploitArgs(searchsploitArgs{CVE: "bad-cve"}); err == nil {
		t.Fatal("expected error for bad CVE")
	}
}

func TestSearchsploitLookupExecute(t *testing.T) {
	root := workspace(t, "README.md")
	const fixture = `{"RESULTS_EXPLOIT":[{"Title":"Apache HTTP Server 2.4.49 - Path Traversal & RCE","EDB-ID":"50383","Date_Published":"2021-10-05","Type":"webapps","Platform":"multiple","Path":"/usr/share/exploitdb/exploits/multiple/webapps/50383.sh"}],"RESULTS_SHELLCODE":[],"RESULTS_PAPERS":[]}`
	argsFile, _ := fakeScanner(t, "searchsploit", fixture, 0)
	out, err := newSearchsploitLookupTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"cve":"CVE-2021-41773"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(readLines(t, argsFile), " "); got != "-j --cve 2021-41773" {
		t.Fatalf("unexpected argv %q", got)
	}
	for _, want := range []string{"EDB-50383", "Apache HTTP Server 2.4.49", "50383.sh"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}
