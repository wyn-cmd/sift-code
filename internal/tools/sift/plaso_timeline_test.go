package sift

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

func TestPlasoParsersAreAnAllowList(t *testing.T) {
	for in, want := range map[string]string{
		"":                      "filestat",
		"  ":                    "filestat",
		"win7":                  "win7",
		"winevtx, prefetch":     "winevtx,prefetch",
		"filestat,filestat,lnk": "filestat,lnk",
		"linux,systemd_journal": "linux,systemd_journal",
	} {
		if got, err := validatePlasoParsers(in); err != nil || got != want {
			t.Errorf("validatePlasoParsers(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"all", "ALL", "filestat --workers 99", "win7;rm -rf /", "!filestat", "filestat,", "../x", "--hashers", "$(id)", "winevtx\nfilestat"} {
		if got, err := validatePlasoParsers(bad); !errors.Is(err, ErrDiskArgRejected) {
			t.Errorf("validatePlasoParsers(%q) = %q, %v, want ErrDiskArgRejected", bad, got, err)
		}
	}
}

func TestPlasoEventFilterIsBuiltFromParsedTimes(t *testing.T) {
	got, err := plasoEventFilter("2026-03-01", "2026-03-02T09:30:00Z")
	if err != nil || got != "date >= DATETIME('2026-03-01T00:00:00') AND date < DATETIME('2026-03-02T09:30:00')" {
		t.Errorf("both = %q, %v", got, err)
	}
	if got, err := plasoEventFilter("2026-03-01T10:00:00+08:00", ""); err != nil || got != "date >= DATETIME('2026-03-01T02:00:00')" {
		t.Errorf("offset zone = %q, %v", got, err)
	}
	if got, err := plasoEventFilter("", ""); err != nil || got != "" {
		t.Errorf("none = %q, %v", got, err)
	}
	for _, bad := range [][2]string{
		{"2026-03-01' OR 1=1 --", ""},
		{"", "yesterday"},
		{"2026-03-02", "2026-03-01"},
		{"2026-03-01", "2026-03-01"},
		{"DATETIME('2026-01-01')", ""},
	} {
		if got, err := plasoEventFilter(bad[0], bad[1]); !errors.Is(err, ErrDiskArgRejected) {
			t.Errorf("plasoEventFilter(%q, %q) = %q, %v, want ErrDiskArgRejected", bad[0], bad[1], got, err)
		}
	}
}

func TestParsePlasoCSV(t *testing.T) {
	out := "datetime,timestamp_desc,parser,display_name,message\n" +
		"2026-12-16T02:09:48.000000+00:00,Creation Time,filestat,EXT:/docs,\"EXT:/docs Type: directory, Mode: 0o755\"\n" +
		"2026-12-16T02:09:49.000000+00:00,Last Access Time,filestat,EXT:/a,\"multi\nline \"\"quoted\"\" text\"\n" +
		"2026-12-16T02:09:50.000000+00:00,Creation Ti"
	cols, rows, dropped, err := parsePlasoCSV([]byte(out), false)
	if err != nil || len(cols) != 5 || len(rows) != 3 || dropped != 0 {
		t.Fatalf("uncut: cols=%v rows=%d dropped=%d err=%v", cols, len(rows), dropped, err)
	}
	if rows[0][4] != "EXT:/docs Type: directory, Mode: 0o755" || strings.Contains(rows[1][4], "\n") || !strings.Contains(rows[1][4], `"quoted"`) {
		t.Errorf("messages = %q / %q", rows[0][4], rows[1][4])
	}
	_, rows, dropped, err = parsePlasoCSV([]byte(out), true)
	if err != nil || len(rows) != 2 || dropped != 1 {
		t.Errorf("cut: rows=%d dropped=%d err=%v", len(rows), dropped, err)
	}
	if _, _, _, err := parsePlasoCSV(nil, false); !errors.Is(err, ErrDiskOutput) {
		t.Errorf("empty err = %v", err)
	}
	long := "datetime,timestamp_desc,parser,display_name,message\nt,d,p,s," + strings.Repeat("x", 1000) + "\n"
	if _, rows, _, _ := parsePlasoCSV([]byte(long), false); len(rows[0][4]) > plasoMessageCols+4 {
		t.Errorf("message not shortened: %d", len(rows[0][4]))
	}
}

func TestPlasoRunArgsKeepWorkSpaceInMemory(t *testing.T) {
	tl := newPlasoTimelineTool(testenv.TempDir(t), DiskEndpoint{CPUs: "3.5", PlasoImage: "local/plaso:pinned"})
	ep, err := tl.host.validate()
	if err != nil {
		t.Fatal(err)
	}
	if got := tl.host.plasoWorkers(ep); got != "3" {
		t.Errorf("workers = %q", got)
	}
	if got := tl.host.plasoWorkers(DiskEndpoint{CPUs: "0.5"}); got != "1" {
		t.Errorf("fractional workers = %q", got)
	}
	if got := tl.host.plasoWorkers(DiskEndpoint{CPUs: "64"}); got != "8" {
		t.Errorf("capped workers = %q", got)
	}
	joined := strings.Join(tl.host.runArgs(ep, diskRun{name: "n", image: ep.PlasoImage, entrypoint: "sh", evidence: "/w/d.img", tmpfs: "2g", args: []string{"-c", plasoScript, "sh", "filestat", "", "--no_vss", "3"}}), " ")
	for _, want := range []string{"--network none", "--read-only", "--tmpfs /tmp:rw,noexec,nosuid,size=2g", "--entrypoint sh local/plaso:pinned -c", "dst=/evidence/image,readonly"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	for _, want := range []string{"--logfile /tmp/l2t.log.gz", "--logfile /tmp/ps.log.gz", "-w /tmp/out.csv", "--storage_file /tmp/t.plaso", "exit 3", "exit 4"} {
		if !strings.Contains(plasoScript, want) {
			t.Errorf("script missing %q", want)
		}
	}
	if strings.Contains(plasoScript, "/evidence/image >") == false || strings.Contains(plasoScript, "-w /evidence") {
		t.Error("the script must read the evidence & write only under /tmp")
	}
}

func TestPlasoTimelineExecuteWithAStubRuntime(t *testing.T) {
	root := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(root, "d.img"), []byte("DISK"), 0o600); err != nil {
		t.Fatal(err)
	}
	tl := newPlasoTimelineTool(root, DiskEndpoint{Runtime: "podman", PlasoImage: "local/plaso:test", CPUs: "2"})
	stubDiskHost(t, tl.host, true)
	csvOut := "datetime,timestamp_desc,parser,display_name,message\n" +
		"2026-03-01T10:00:00.000000+00:00,Creation Time,filestat,EXT:/docs,docs created\n" +
		"2026-03-01T10:05:00.000000+00:00,Last Access Time,winevtx,EVTX:Security,logon by mallory\n"
	var gotArgs []string
	tl.host.run = func(_ context.Context, _ string, args []string, _ time.Duration) (scannerResult, error) {
		gotArgs = args
		return scannerResult{stdout: []byte(csvOut)}, nil
	}
	call := func(args string) (string, error) { return tl.Execute(context.Background(), json.RawMessage(args)) }

	out, err := call(`{"image":"d.img","parsers":"filestat,winevtx","after":"2026-03-01","filter":"MALLORY"}`)
	if err != nil {
		t.Fatal(err)
	}
	tail := gotArgs[slices.Index(gotArgs, plasoScript)-1:]
	want := []string{"-c", plasoScript, "sh", "filestat,winevtx", "date >= DATETIME('2026-03-01T00:00:00')", "--no_vss", "2"}
	if !slices.Equal(tail, want) {
		t.Errorf("script args = %q, want %q", tail, want)
	}
	if !strings.Contains(out, "matched 1/2") || !strings.Contains(out, "logon by mallory") || strings.Contains(out, "docs created") || !strings.Contains(out, "parsers: filestat,winevtx") {
		t.Errorf("timeline = %q", out)
	}
	if _, err := call(`{"image":"d.img","vss":true}`); err != nil || !slices.Contains(gotArgs, "") || slices.Contains(gotArgs, "--no_vss") {
		t.Errorf("vss run: err=%v args=%q", err, gotArgs)
	}

	tl.host.run = func(context.Context, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{exitCode: plasoExtractFail, stderr: "Unable to open the image"}, nil
	}
	if _, err := call(`{"image":"d.img"}`); !errors.Is(err, ErrDiskOutput) || !strings.Contains(err.Error(), "log2timeline failed") || !strings.Contains(err.Error(), "Unable to open the image") {
		t.Errorf("extract failure = %v", err)
	}
	tl.host.run = func(context.Context, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{exitCode: plasoSortFail, stderr: "bad filter"}, nil
	}
	if _, err := call(`{"image":"d.img"}`); !errors.Is(err, ErrDiskOutput) || !strings.Contains(err.Error(), "psort failed") {
		t.Errorf("sort failure = %v", err)
	}
	tl.host.run = func(context.Context, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{exitCode: 137}, nil
	}
	if _, err := call(`{"image":"d.img"}`); !errors.Is(err, ErrDiskOutput) || !strings.Contains(err.Error(), "exited 137") {
		t.Errorf("killed run = %v", err)
	}
	tl.host.run = func(context.Context, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{stdout: []byte(csvOut), truncated: true, stderr: "warning text"}, nil
	}
	out, err = call(`{"image":"d.img","max_rows":1}`)
	if err != nil || !strings.Contains(out, "reached the 16 MiB cap") || !strings.Contains(out, "plaso reported: warning text") {
		t.Errorf("cut run = %q, %v", out, err)
	}
	for _, bad := range []string{`{"image":"d.img","parsers":"all"}`, `{"image":"d.img","after":"x"}`, `{"image":"../d.img"}`, `{}`} {
		if _, err := call(bad); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
}
