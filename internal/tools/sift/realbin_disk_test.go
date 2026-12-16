//go:build realbin

package sift

// These tools start their own containers, so they run on the host with
// SIFT_REALBIN_CONTAINERS=1 against the real images pull builds & fetches.

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

func needFixtureTools(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := exec.LookPath(n); err != nil {
			t.Skipf("%s is needed to build a disk image fixture", n)
		}
	}
}

func fixtureRun(t *testing.T, stdin string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

// partitionedExt4 returns a 24 MiB DOS-partitioned disk whose one ext4
// partition starts at sector 2048 & holds docs/hello.txt and secret.txt.
func partitionedExt4(t *testing.T, dir string) string {
	t.Helper()
	needFixtureTools(t, "mke2fs", "sfdisk")
	src := filepath.Join(dir, "src")
	writeFiles(t, src, map[string]string{"docs/hello.txt": "hello forensic world\nsecond line\n", "secret.txt": "top secret content\n"})
	part := filepath.Join(dir, "part.img")
	if err := os.Truncate(mustCreate(t, part), 16<<20); err != nil {
		t.Fatal(err)
	}
	fixtureRun(t, "", "mke2fs", "-q", "-t", "ext4", "-d", src, "-L", "SIFTFX", part)
	disk := filepath.Join(dir, "disk.img")
	if err := os.Truncate(mustCreate(t, disk), 24<<20); err != nil {
		t.Fatal(err)
	}
	fixtureRun(t, "label: dos\n2048,,L\n", "sfdisk", "-q", disk)
	data, err := os.ReadFile(part)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(disk, os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(data, 2048*512); err != nil {
		t.Fatal(err)
	}
	return disk
}

func mustCreate(t *testing.T, path string) string {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// fatWithDeleted returns a FAT16 image holding keep.txt & a deleted gone.txt.
func fatWithDeleted(t *testing.T, dir string) string {
	t.Helper()
	needFixtureTools(t, "mkfs.vfat", "mcopy", "mdel")
	img := filepath.Join(dir, "fat.img")
	if err := os.Truncate(mustCreate(t, img), 32<<20); err != nil {
		t.Fatal(err)
	}
	fixtureRun(t, "", "mkfs.vfat", "-F", "16", img)
	writeFiles(t, filepath.Join(dir, "fatsrc"), map[string]string{"keep.txt": "keep data\n", "gone.txt": "gone data that was deleted\n"})
	fixtureRun(t, "", "mcopy", "-i", img, filepath.Join(dir, "fatsrc", "keep.txt"), "::KEEP.TXT")
	fixtureRun(t, "", "mcopy", "-i", img, filepath.Join(dir, "fatsrc", "gone.txt"), "::GONE.TXT")
	fixtureRun(t, "", "mdel", "-i", img, "::GONE.TXT")
	return img
}

func TestRealContainerDiskForensics(t *testing.T) {
	rt := needContainers(t)
	root := testenv.TempDir(t)
	ep := DiskEndpoint{Runtime: rt}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	pulled, err := PullDisk(ctx, ep, "", io.Discard, os.Stderr)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(pulled) != 2 || pulled[0] != DiskDefaultTSKImage || pulled[1] != DiskDefaultPlasoImage {
		t.Fatalf("pulled %v", pulled)
	}
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		_, _ = StopDisk(c, ep)
	})
	if st := ProbeDisk(ctx, ep); st.Err != nil || !st.TSKPresent || !st.PlasoPresent {
		t.Fatalf("probe after pull: %+v", st)
	}

	disk := partitionedExt4(t, root)
	tsk := newDiskInspectTool(root, ep)
	run := func(args string) string { t.Helper(); return execTool(t, tsk, args) }

	wantAll(t, run(`{"image":"disk.img","op":"img_stat"}`), "Image Type: raw", "25165824")
	wantAll(t, run(`{"image":"disk.img","op":"mmls"}`), "DOS Partition Table", "Linux (0x83)", "0000002048")
	wantAll(t, run(`{"image":"disk.img","op":"fsstat","offset":2048}`), "Ext4", "SIFTFX")
	listing := run(`{"image":"disk.img","op":"fls","offset":2048,"recursive":true,"times":true}`)
	wantAll(t, listing, "docs/hello.txt", "secret.txt", "modified", "33")
	m := regexp.MustCompile(`r/r\t(\d+)\t[^\t]*\tdocs/hello\.txt`).FindStringSubmatch(listing)
	if m == nil {
		t.Fatalf("no inode for hello.txt in:\n%s", listing)
	}
	inode := m[1]
	wantAll(t, run(`{"image":"disk.img","op":"icat","offset":2048,"inode":"`+inode+`"}`), "hello forensic world", "second line", "33 bytes")
	wantAll(t, run(`{"image":"disk.img","op":"istat","offset":2048,"inode":"`+inode+`"}`), "Allocated", "size: 33")
	wantAll(t, run(`{"image":"disk.img","op":"fls","offset":2048,"recursive":true,"filter":"SECRET"}`), "secret.txt", "matched 1/")
	wantNone(t, run(`{"image":"disk.img","op":"fls","offset":2048,"recursive":true,"filter":"SECRET"}`), "hello.txt")
	if _, err := tsk.Execute(ctx, []byte(`{"image":"disk.img","op":"fsstat"}`)); err == nil || !strings.Contains(err.Error(), "exit") {
		t.Errorf("fsstat without the partition offset should fail with the tool's own message, got %v", err)
	}

	fatWithDeleted(t, root)
	del := run(`{"image":"fat.img","op":"fls","deleted_only":true}`)
	if !regexp.MustCompile(`(?i)\tyes\t.*ONE\.TXT`).MatchString(del) {
		t.Errorf("the deleted FAT entry is not listed as deleted:\n%s", del)
	}
	if dm := regexp.MustCompile(`(?i)\t(\d+)\tyes\t`).FindStringSubmatch(del); dm != nil {
		t.Logf("deleted inode %s: %s", dm[1], run(`{"image":"fat.img","op":"icat","inode":"`+dm[1]+`"}`))
	}

	if err := os.Chmod(disk, 0o600); err != nil {
		t.Fatal(err)
	}
	wantAll(t, run(`{"image":"disk.img","op":"mmls"}`), "Linux (0x83)")

	tl := newPlasoTimelineTool(root, ep)
	tline := func(args string) string { t.Helper(); return execTool(t, tl, args) }
	wantAll(t, tline(`{"image":"disk.img"}`), "parsers: filestat", "docs/hello.txt", "Creation Time", "filestat")
	wantAll(t, tline(`{"image":"disk.img","after":"2000-01-01","filter":"secret"}`), "secret.txt", "matched")
	wantAll(t, tline(`{"image":"disk.img","before":"2000-01-01"}`), "0 rows")
	wantAll(t, tline(`{"image":"disk.img","after":"2999-01-01"}`), "0 rows")
	if _, err := tl.Execute(ctx, []byte(`{"image":"disk.img","parsers":"filestat --hashers sha256"}`)); err == nil {
		t.Error("an option smuggled through parsers was not rejected")
	}
}

// TestRealContainerDiskIsolation checks the flags do what they claim inside a
// real container: no network device but loopback, no write to the evidence or
// the root file system, & the process runs as the host user.
func TestRealContainerDiskIsolation(t *testing.T) {
	rt := needContainers(t)
	root := testenv.TempDir(t)
	ep := DiskEndpoint{Runtime: rt}
	h := newDiskHost(root, ep)
	vep, bin, image, err := h.ready(context.Background(), diskSleuthKit)
	if err != nil {
		t.Skipf("run TestRealContainerDiskForensics first to pull the images: %v", err)
	}
	evidence := filepath.Join(root, "e.img")
	if err := os.WriteFile(evidence, []byte("EVIDENCE"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `ls /sys/class/net | tr '\n' ' '; echo; (echo x >> /evidence/image) 2>/dev/null; echo evidence-write=$?; (touch /rootfs-probe) 2>/dev/null; echo rootfs-write=$?; (touch /tmp/ok) 2>/dev/null; echo tmp-write=$?; echo uid=$(id -u); head -c 8 /evidence/image`
	res, err := h.runIn(context.Background(), vep, bin, diskRun{image: image, entrypoint: "sh", evidence: evidence, tmpfs: "16m", args: []string{"-c", script}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.stdout)
	wantAll(t, out, "lo", "tmp-write=0", "EVIDENCE")
	wantNone(t, out, "eth0", "tap0", "evidence-write=0", "rootfs-write=0")
	if uid := os.Getuid(); uid > 0 && !strings.Contains(out, "uid="+strconv.Itoa(uid)) {
		t.Errorf("the container did not run as the host user %d:\n%s", uid, out)
	}
	if info, err := os.Stat(evidence); err != nil || info.Size() != 8 {
		t.Errorf("the evidence file changed: %v %v", info, err)
	}
}
