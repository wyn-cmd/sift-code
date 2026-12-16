package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

const evtxTimeline = `{ "Timestamp":"2020-10-23 21:58:07.601 +00:00","RuleTitle":"Proc Access","Level":"low","Computer":"WIN10","Channel":"Sysmon","EventID":10,"RecordID":1,"Details":{"SrcProc":"C:\\Windows\\system32\\svchost.exe","TgtProc":"explorer.exe"},"RuleID":"a" }
{ "Timestamp":"2020-10-23 21:59:07.601 +00:00","RuleTitle":"Proc Access","Level":"low","Computer":"WIN10","Channel":"Sysmon","EventID":10,"RecordID":2,"Details":{"SrcProc":"x"},"RuleID":"a" }
{ "Timestamp":"2020-10-23 22:00:00.000 +00:00","RuleTitle":"Schtasks Creation","Level":"high","Computer":"WIN10","Channel":"Sysmon","EventID":1,"RecordID":3,"Details":{"Cmdline":"schtasks /create /tn x"},"RuleID":"b" }
{ "Timestamp":"2020-10-23 22:01:00.000 +00:00","RuleTitle":"Mimikatz","Level":"crit","Computer":"DC01","Channel":"Sec","EventID":4688,"RecordID":4,"Details":{},"RuleID":"c" }
`

// fakeHayabusa writes timeline to whatever path follows -o, & records argv.
func fakeHayabusa(t *testing.T, timeline string, code int) (argsFile string) {
	t.Helper()
	dir := testenv.TempDir(t)
	argsFile = filepath.Join(dir, "args")
	if err := os.WriteFile(filepath.Join(dir, "timeline"), []byte(timeline), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\nwhile [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then cp " + filepath.Join(dir, "timeline") + " \"$2\"; fi; shift; done\nexit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "hayabusa"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return argsFile
}

func TestEvtxHuntGroupsDetectionsByRuleMostSevereFirst(t *testing.T) {
	root := workspace(t, "logs/a.evtx", "rules/config/x")
	argsFile := fakeHayabusa(t, evtxTimeline, 0)
	out, err := newEvtxHuntTool(scannerHost{root: root}, HayabusaEndpoint{}).Execute(context.Background(), json.RawMessage(`{"path":"logs/a.evtx","rules":"rules"}`))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(readLines(t, argsFile), " ")
	for _, want := range []string{"dfir-timeline -f ./logs/a.evtx -t jsonl -o ", "-w -q -N -Q -C -U -m low -r " + filepath.Join(root, "rules") + " -c " + filepath.Join(root, "rules", "config")} {
		if !strings.Contains(args, want) {
			t.Errorf("argv %q missing %q", args, want)
		}
	}
	for _, want := range []string{"4 detections from 3 rules on 2 computers (critical=1 high=1 medium=0 low=2 informational=0)", "[CRITICAL] Mimikatz x1", "[LOW] Proc Access x2, 2020-10-23 21:58:07.601 +00:00 to 2020-10-23 21:59:07.601 +00:00"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "Mimikatz") > strings.Index(out, "Schtasks") || strings.Index(out, "Schtasks") > strings.Index(out, "Proc Access") {
		t.Errorf("rules must list most severe first:\n%s", out)
	}
}

func TestEvtxHuntScansAFolderWithTimeWindowAndLevel(t *testing.T) {
	root := workspace(t, "logs/a.evtx", "rules/x")
	argsFile := fakeHayabusa(t, "", 0)
	tl := newEvtxHuntTool(scannerHost{root: root}, HayabusaEndpoint{})
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"path":"logs","rules":"rules","min_level":"high","since":"2020-10-23","until":"2020-10-24 00:00:00 +00:00"}`)); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(readLines(t, argsFile), " ")
	for _, want := range []string{"-d ./logs", "-m high", "--timeline-start 2020-10-23", "--timeline-end 2020-10-24 00:00:00 +00:00"} {
		if !strings.Contains(args, want) {
			t.Errorf("argv %q missing %q", args, want)
		}
	}
	if strings.Contains(args, " -c ") {
		t.Errorf("no config folder in the rules, so no -c: %q", args)
	}
}

func TestEvtxHuntRefusesBadInputBeforeRunning(t *testing.T) {
	root := workspace(t, "a.evtx", "rules/x")
	tl := newEvtxHuntTool(scannerHost{root: root}, HayabusaEndpoint{})
	for name, args := range map[string]string{
		"level":   `{"path":"a.evtx","rules":"rules","min_level":"severe"}`,
		"since":   `{"path":"a.evtx","rules":"rules","since":"yesterday"}`,
		"nopath":  `{}`,
		"escape":  `{"path":"../x.evtx","rules":"rules"}`,
		"badrule": `{"path":"a.evtx","rules":"../rules"}`,
	} {
		if _, err := tl.Execute(context.Background(), json.RawMessage(args)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEvtxHuntNamesAMissingRuleFolderAndAFailedRun(t *testing.T) {
	root := workspace(t, "a.evtx")
	t.Setenv("PATH", testenv.TempDir(t))
	if _, err := newEvtxHuntTool(scannerHost{root: root}, HayabusaEndpoint{}).Execute(context.Background(), json.RawMessage(`{"path":"a.evtx"}`)); !errors.Is(err, ErrHayabusaRules) {
		t.Errorf("err = %v, want ErrHayabusaRules", err)
	}
	root = workspace(t, "a.evtx", "rules/x")
	fakeHayabusa(t, "", 3)
	_, err := newEvtxHuntTool(scannerHost{root: root}, HayabusaEndpoint{}).Execute(context.Background(), json.RawMessage(`{"path":"a.evtx","rules":"rules"}`))
	if !errors.Is(err, ErrScannerOutput) {
		t.Errorf("err = %v, want ErrScannerOutput", err)
	}
	if _, err := parseEvtxTimeline([]byte("not json\n")); err == nil {
		t.Error("garbage timeline must be refused")
	}
}

func TestEvtxHuntFindsRulesBesideTheBinary(t *testing.T) {
	root := workspace(t, "a.evtx")
	dir := testenv.TempDir(t)
	if err := os.MkdirAll(filepath.Join(dir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	argsFile := fakeHayabusa(t, "", 0)
	bin := filepath.Join(filepath.Dir(argsFile), "hayabusa")
	if err := os.Rename(bin, filepath.Join(dir, "hayabusa")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := newEvtxHuntTool(scannerHost{root: root}, HayabusaEndpoint{}).Execute(context.Background(), json.RawMessage(`{"path":"a.evtx"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestResolveHayabusaRulesDirReadsItsVariable(t *testing.T) {
	got := ResolveHayabusaRulesDir(func(k string) string {
		if k == "HAYABUSA_RULES_DIR" {
			return " /opt/rules "
		}
		return ""
	})
	if got != "/opt/rules" {
		t.Errorf("got %q", got)
	}
}
