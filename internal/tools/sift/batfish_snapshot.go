package sift

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ErrBatfishSnapshot means a config directory cannot become a Batfish snapshot.
var ErrBatfishSnapshot = errors.New("config directory refused as a Batfish snapshot")

const (
	batfishMaxFiles     = 5000
	batfishMaxFileBytes = 16 << 20
	batfishMaxBytes     = 128 << 20
)

// batfishLayoutDirs are the top-level folders Batfish reads from a snapshot. A directory holding any of them is uploaded as laid out, otherwise every file is a device config.
var batfishLayoutDirs = []string{"configs", "hosts", "iptables", "aws_configs", "azure_configs", "batfish", "sonic_configs", "checkpoint_management"}

type batfishSnapshot struct {
	dir     string
	name    string
	zip     []byte
	files   int
	skipped int
}

// buildBatfishSnapshot zips the regular files under dir, which must resolve inside root. Symlinks and dot-entries are skipped, never followed.
func buildBatfishSnapshot(root, dir string) (batfishSnapshot, error) {
	abs, ok := resolveConfinedPath(root, dir)
	if !ok || strings.TrimSpace(dir) == "" {
		return batfishSnapshot{}, fmt.Errorf("%w: %q: %w", ErrBatfishSnapshot, dir, ErrPathOutsideWorkspace)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return batfishSnapshot{}, fmt.Errorf("%w: %q: %w", ErrBatfishSnapshot, dir, err)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return batfishSnapshot{}, fmt.Errorf("%w: workspace: %w", ErrBatfishSnapshot, err)
	}
	if _, inside := resolveConfinedPath(realRoot, real); !inside {
		return batfishSnapshot{}, fmt.Errorf("%w: %q: %w", ErrBatfishSnapshot, dir, ErrPathOutsideWorkspace)
	}
	if info, err := os.Stat(real); err != nil || !info.IsDir() {
		return batfishSnapshot{}, fmt.Errorf("%w: %q is not a directory", ErrBatfishSnapshot, dir)
	}
	laidOut := false
	for _, d := range batfishLayoutDirs {
		if info, err := os.Lstat(filepath.Join(real, d)); err == nil && info.IsDir() {
			laidOut = true
		}
	}
	type entry struct{ name, path string }
	var entries []entry
	snap := batfishSnapshot{dir: dir}
	total := int64(0)
	walkErr := filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != real && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			snap.skipped++
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			snap.skipped++
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > batfishMaxFileBytes {
			return fmt.Errorf("%s is larger than 16MB", p)
		}
		total += info.Size()
		if total > batfishMaxBytes || len(entries) >= batfishMaxFiles {
			return fmt.Errorf("more than %d files or 128MB", batfishMaxFiles)
		}
		rel, _ := filepath.Rel(real, p)
		name := filepath.ToSlash(rel)
		if !laidOut {
			name = "configs/" + name
		}
		entries = append(entries, entry{name: "snapshot/" + name, path: p})
		return nil
	})
	if walkErr != nil {
		return batfishSnapshot{}, fmt.Errorf("%w: %q: %w", ErrBatfishSnapshot, dir, walkErr)
	}
	if len(entries) == 0 {
		return batfishSnapshot{}, fmt.Errorf("%w: %q holds no config files", ErrBatfishSnapshot, dir)
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	sum := sha256.New()
	for _, e := range entries {
		data, err := os.ReadFile(e.path)
		if err != nil {
			return batfishSnapshot{}, fmt.Errorf("%w: %w", ErrBatfishSnapshot, err)
		}
		fmt.Fprintf(sum, "%s\x00%d\x00", e.name, len(data))
		sum.Write(data)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate})
		if err != nil {
			return batfishSnapshot{}, fmt.Errorf("%w: %w", ErrBatfishSnapshot, err)
		}
		if _, err := io.Copy(w, bytes.NewReader(data)); err != nil {
			return batfishSnapshot{}, fmt.Errorf("%w: %w", ErrBatfishSnapshot, err)
		}
	}
	if err := zw.Close(); err != nil {
		return batfishSnapshot{}, fmt.Errorf("%w: %w", ErrBatfishSnapshot, err)
	}
	snap.name = "sift-" + hex.EncodeToString(sum.Sum(nil))[:16]
	snap.zip = buf.Bytes()
	snap.files = len(entries)
	return snap, nil
}
