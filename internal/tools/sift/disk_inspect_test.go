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

func TestDiskInspectArgsAllowListAndOptions(t *testing.T) {
	cases := []struct {
		in   diskInspectArgs
		want []string
	}{
		{diskInspectArgs{Op: "img_stat"}, []string{"/evidence/image"}},
		{diskInspectArgs{Op: "mmls", ImageType: "raw"}, []string{"-i", "raw", "/evidence/image"}},
		{diskInspectArgs{Op: "fsstat", Offset: 2048, FSType: "ext4"}, []string{"-o", "2048", "-f", "ext4", "/evidence/image"}},
		{diskInspectArgs{Op: "fls", Offset: 2048, Recursive: true, Times: true, DeletedOnly: true}, []string{"-o", "2048", "-r", "-p", "-l", "-d", "/evidence/image"}},
		{diskInspectArgs{Op: "fls", Inode: "13"}, []string{"/evidence/image", "13"}},
		{diskInspectArgs{Op: "istat", Inode: "5-128-1"}, []string{"/evidence/image", "5-128-1"}},
		{diskInspectArgs{Op: " icat ", Inode: "14"}, []string{"/evidence/image", "14"}},
	}
	for _, c := range cases {
		_, got, err := buildDiskInspectArgs(c.in)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%+v: args=%v err=%v, want %v", c.in, got, err, c.want)
		}
	}
}

func TestDiskInspectArgsRejectAnythingOutsideTheAllowList(t *testing.T) {
	for _, bad := range []diskInspectArgs{
		{Op: "tsk_recover"},
		{Op: "mactime"},
		{Op: "fls; rm -rf /"},
		{Op: ""},
		{Op: "icat"},
		{Op: "istat"},
		{Op: "icat", Inode: "14; id"},
		{Op: "icat", Inode: "--help"},
		{Op: "icat", Inode: "-1"},
		{Op: "icat", Inode: "14 15"},
		{Op: "fls", Inode: "$(id)"},
		{Op: "mmls", Inode: "14"},
		{Op: "img_stat", Offset: 2048},
		{Op: "fls", Offset: -1},
		{Op: "fls", Offset: diskMaxOffset + 1},
		{Op: "fls", FSType: "bogus"},
		{Op: "fls", FSType: "-x"},
		{Op: "mmls", FSType: "ntfs"},
		{Op: "fls", ImageType: "-o"},
		{Op: "fls", ImageType: "iso"},
		{Op: "icat", Inode: "14", Recursive: true},
		{Op: "fsstat", DeletedOnly: true},
		{Op: "istat", Inode: "14", Times: true},
	} {
		if _, args, err := buildDiskInspectArgs(bad); !errors.Is(err, ErrDiskArgRejected) {
			t.Errorf("%+v: args=%v err=%v, want ErrDiskArgRejected", bad, args, err)
		}
	}
}

func TestDiskConfigValidation(t *testing.T) {
	h := newDiskHost(testenv.TempDir(t), DiskEndpoint{Runtime: "podman", TSKImage: "local/tsk:v1", PlasoImage: "local/plaso:v1", Memory: "6g", CPUs: "1.5"})
	if _, err := h.validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, bad := range []DiskEndpoint{
		{Runtime: "lxc"},
		{TSKImage: "--privileged"},
		{TSKImage: "bad image"},
		{PlasoImage: "-v /:/host"},
		{Memory: "0g"},
		{Memory: "unlimited"},
		{CPUs: "0"},
		{CPUs: "128"},
		{CPUs: "two"},
	} {
		if _, err := newDiskHost(testenv.TempDir(t), bad).validate(); !errors.Is(err, ErrDiskConfig) {
			t.Errorf("validate(%+v) err = %v, want ErrDiskConfig", bad, err)
		}
	}
	ep := newDiskHost(".", DiskEndpoint{}).normalized()
	if ep.TSKImage != DiskDefaultTSKImage || ep.PlasoImage != DiskDefaultPlasoImage || ep.Memory != "4g" || ep.CPUs != "2" {
		t.Errorf("defaults = %+v", ep)
	}
}

func TestDiskRunArgsAreHardenedAndOffline(t *testing.T) {
	h := newDiskHost(testenv.TempDir(t), DiskEndpoint{TSKImage: "local/tsk:pinned"})
	ep, err := h.validate()
	if err != nil {
		t.Fatal(err)
	}
	args := h.runArgs(ep, diskRun{name: "sift-code-disk-deadbeef", image: ep.TSKImage, entrypoint: "fls", evidence: "/work/disk.img", tmpfs: "64m", args: []string{"-r", "/evidence/image"}})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"run --rm --pull never",
		"--name sift-code-disk-deadbeef",
		"--network none",
		"--read-only",
		"--tmpfs /tmp:rw,noexec,nosuid,size=64m",
		"-e HOME=/tmp",
		"--memory 4g",
		"--cpus 2",
		"--pids-limit 512",
		"--cap-drop ALL",
		"--security-opt no-new-privileges",
		"--security-opt label=disable",
		"--label io.sift-code.managed=disk",
		"--mount type=bind,src=/work/disk.img,dst=/evidence/image,readonly",
		"--entrypoint fls local/tsk:pinned -r /evidence/image",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in args: %s", want, joined)
		}
	}
	for _, banned := range []string{"--privileged", "--network host", "--volume", "-v ", "readonly=false"} {
		if strings.Contains(joined, banned) {
			t.Errorf("unexpected %q in args: %s", banned, joined)
		}
	}
}

func TestWithContainerUserMapsTheHostUser(t *testing.T) {
	base := []string{"run", "--rm", "--network", "none", "img"}
	podman := withContainerUser("/usr/bin/podman", base)
	docker := withContainerUser("/usr/bin/docker", base)
	if os.Getuid() <= 0 {
		if !slices.Equal(podman, base) || !slices.Equal(docker, base) {
			t.Fatalf("root must be left alone: %v %v", podman, docker)
		}
		return
	}
	user := strings.Join(podman[1:3], " ")
	if podman[0] != "run" || !strings.HasPrefix(user, "--user ") || !strings.Contains(strings.Join(podman, " "), "--userns keep-id") {
		t.Errorf("podman args = %v", podman)
	}
	if strings.Contains(strings.Join(docker, " "), "--userns") || docker[1] != "--user" {
		t.Errorf("docker args = %v", docker)
	}
	if !slices.Equal(podman[len(podman)-4:], base[1:]) {
		t.Errorf("original arguments must follow unchanged: %v", podman)
	}
	if len(base) != 5 || base[1] != "--rm" {
		t.Errorf("the input slice was modified: %v", base)
	}
}

func TestParseFLSKeepsEveryLine(t *testing.T) {
	out := "d/d 11:\tlost+found\t2026-12-16 02:09:48 (UTC)\t2026-12-16 02:09:48 (UTC)\t2026-12-16 02:09:48 (UTC)\t2026-12-16 02:09:48 (UTC)\t12288\t0\t0\n" +
		"-/r * 16:\tdocs/gone.txt\t2026-12-16 02:09:48 (UTC)\t2026-12-16 02:09:48 (UTC)\t2026-12-16 02:09:48 (UTC)\t2026-12-16 02:09:48 (UTC)\t5\t1000\t1000\n" +
		"r/r 128-1:\tfile with spaces.txt\t0\t0\t0\t0\t0\t0\t0\n" +
		"warning: something odd\n"
	cols, rows, notes := parseFLS(out, true)
	if len(cols) != 11 || len(rows) != 3 || len(notes) != 1 {
		t.Fatalf("cols=%d rows=%d notes=%v", len(cols), len(rows), notes)
	}
	if rows[0][0] != "d/d" || rows[0][1] != "11" || rows[0][2] != "" || rows[0][3] != "lost+found" {
		t.Errorf("row 0 = %q", rows[0])
	}
	if rows[1][1] != "16" || rows[1][2] != "yes" || rows[1][3] != "docs/gone.txt" || rows[1][8] != "5" {
		t.Errorf("deleted row = %q", rows[1])
	}
	if rows[2][1] != "128-1" || rows[2][3] != "file with spaces.txt" {
		t.Errorf("spaced row = %q", rows[2])
	}
	short, srows, _ := parseFLS("r/r 14:\tdocs/hello.txt\n", false)
	if len(short) != 4 || len(srows) != 1 || len(srows[0]) != 4 {
		t.Errorf("short = %v %v", short, srows)
	}
}

func TestEvidenceTextShowsTextOrHex(t *testing.T) {
	if text, hexed := evidenceText([]byte("hello forensic world\n"), 100); hexed || text != "hello forensic world\n" {
		t.Errorf("text = %q hexed=%v", text, hexed)
	}
	if text, _ := evidenceText([]byte("abcdefghij"), 4); text != "abcd" {
		t.Errorf("cut text = %q", text)
	}
	text, hexed := evidenceText([]byte{0x00, 0x01, 'A', 'B', 0xff, 0x7f}, 100)
	if !hexed || !strings.Contains(text, "00000000  00 01 41 42 ff 7f") || !strings.Contains(text, "|..AB..|") {
		t.Errorf("hex = %q hexed=%v", text, hexed)
	}
	if _, hexed := evidenceText([]byte("MZ\x90\x00\x03"), 100); !hexed {
		t.Error("a NUL byte must force a hex dump")
	}
}

func TestDiskEvidenceFileConfinement(t *testing.T) {
	root := testenv.TempDir(t)
	outside := filepath.Join(testenv.TempDir(t), "escape.img")
	if err := os.WriteFile(outside, []byte("DISK"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ok.img"), []byte("DISK"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "empty.img"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.img")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if got, err := resolveEvidenceFile(root, "ok.img", ErrDiskEvidenceFile); err != nil || !strings.HasSuffix(got, "ok.img") {
		t.Fatalf("ok.img = %q, %v", got, err)
	}
	for rel, want := range map[string]error{
		"../escape.img": ErrPathOutsideWorkspace,
		"link.img":      ErrPathOutsideWorkspace,
		"empty.img":     ErrDiskEvidenceFile,
		"missing.img":   ErrDiskEvidenceFile,
		"":              ErrDiskEvidenceFile,
	} {
		if _, err := resolveEvidenceFile(root, rel, ErrDiskEvidenceFile); !errors.Is(err, want) {
			t.Errorf("%q: err = %v, want %v", rel, err, want)
		}
	}
}

func stubDiskHost(t *testing.T, h *diskHost, present bool) *[]string {
	t.Helper()
	h.lookPath = func(bin string) (string, error) {
		if bin == "podman" {
			return "/usr/bin/podman", nil
		}
		return "", errors.New("not found")
	}
	var removed []string
	h.inspect = func(_ context.Context, _ string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "rm" {
			removed = append(removed, args[len(args)-1])
			return "", nil
		}
		if !present {
			return "", errors.New("no such image")
		}
		return "{}", nil
	}
	h.nextName = func() string { return "sift-code-disk-test" }
	return &removed
}

func TestDiskInspectExecuteWithAStubRuntime(t *testing.T) {
	root := testenv.TempDir(t)
	if err := os.WriteFile(filepath.Join(root, "d.img"), []byte("DISK"), 0o600); err != nil {
		t.Fatal(err)
	}
	tl := newDiskInspectTool(root, DiskEndpoint{Runtime: "podman", TSKImage: "local/tsk:test"})
	present := false
	removed := stubDiskHost(t, tl.host, false)
	tl.host.inspect = func(_ context.Context, _ string, args ...string) (string, error) {
		if args[0] == "rm" {
			*removed = append(*removed, args[len(args)-1])
			return "", nil
		}
		if !present {
			return "", errors.New("no such image")
		}
		return "{}", nil
	}
	call := func(args string) (string, error) { return tl.Execute(context.Background(), json.RawMessage(args)) }

	if _, err := call(`{"image":"d.img","op":"fls"}`); !errors.Is(err, ErrDiskImageMissing) {
		t.Fatalf("missing image err = %v", err)
	}
	present = true
	var gotArgs []string
	tl.host.run = func(_ context.Context, _ string, args []string, _ time.Duration) (scannerResult, error) {
		gotArgs = args
		return scannerResult{stdout: []byte("d/d 13:\tdocs\nr/r 14:\tdocs/hello.txt\nr/r 15:\tsecret.txt\n")}, nil
	}
	out, err := call(`{"image":"d.img","op":"fls","offset":2048,"recursive":true,"filter":"HELLO"}`)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(gotArgs, " ")
	if !strings.Contains(joined, "--entrypoint fls local/tsk:test -o 2048 -r -p /evidence/image") || !strings.Contains(joined, "--network none") {
		t.Errorf("args = %s", joined)
	}
	if !strings.Contains(out, "matched 1/3") || !strings.Contains(out, "docs/hello.txt") || strings.Contains(out, "secret.txt") {
		t.Errorf("listing = %q", out)
	}

	tl.host.run = func(context.Context, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{stdout: []byte("hello forensic world\nsecond line\n")}, nil
	}
	out, err = call(`{"image":"d.img","op":"icat","inode":"14","offset":2048}`)
	if err != nil || !strings.Contains(out, "inode 14: 33 bytes, showing the first 33 as text") || !strings.Contains(out, "second line") {
		t.Errorf("icat = %q, %v", out, err)
	}

	tl.host.run = func(context.Context, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{exitCode: 1, stderr: "Cannot determine file system type"}, nil
	}
	if _, err := call(`{"image":"d.img","op":"fsstat"}`); !errors.Is(err, ErrDiskOutput) || !strings.Contains(err.Error(), "Cannot determine file system type") || !strings.Contains(err.Error(), "exit 1") {
		t.Errorf("failure err = %v", err)
	}

	tl.host.run = func(context.Context, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{}, ErrDiskTimeout
	}
	*removed = nil
	if _, err := call(`{"image":"d.img","op":"mmls"}`); !errors.Is(err, ErrDiskTimeout) || len(*removed) != 1 || (*removed)[0] != "sift-code-disk-test" {
		t.Errorf("timeout err = %v, removed = %v", err, *removed)
	}

	for _, bad := range []string{`{"image":"d.img","op":"tsk_recover"}`, `{"image":"../x.img","op":"mmls"}`, `{"image":"d.img","op":"icat"}`, `not json`} {
		if _, err := call(bad); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
	noRuntime := newDiskInspectTool(root, DiskEndpoint{Runtime: "docker"})
	noRuntime.host.lookPath = func(string) (string, error) { return "", errors.New("none") }
	if _, err := noRuntime.Execute(context.Background(), json.RawMessage(`{"image":"d.img","op":"mmls"}`)); !errors.Is(err, ErrDiskNoRuntime) {
		t.Errorf("no runtime err = %v", err)
	}
}
