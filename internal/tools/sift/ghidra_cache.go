package sift

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	ghidraCacheFormat      = 1
	ghidraCacheMaxProjects = 6
	ghidraCacheLockStale   = time.Hour
)

type ghidraHeadlessIdentity struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
}

type ghidraCacheMeta struct {
	Format   int                    `json:"format"`
	Program  string                 `json:"program"`
	Headless ghidraHeadlessIdentity `json:"headless"`
}

type ghidraProjectCache struct {
	root, lockPath, key string
	program             string
	reuse               bool
	headless            ghidraHeadlessIdentity
}

func ghidraFileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func ghidraHeadlessInfo(path string) (ghidraHeadlessIdentity, error) {
	info, err := os.Stat(path)
	if err != nil {
		return ghidraHeadlessIdentity{}, err
	}
	return ghidraHeadlessIdentity{Path: path, Size: info.Size(), ModTime: info.ModTime().UnixNano()}, nil
}

// openGhidraProjectCache reserves a project directory keyed by the binary's
// digest. A lock held by another call yields nil, so that call runs ephemeral.
func openGhidraProjectCache(base, binary, headless string) *ghidraProjectCache {
	base = strings.TrimSpace(base)
	if base == "" {
		return nil
	}
	key, err := ghidraFileDigest(binary)
	if err != nil {
		return nil
	}
	ident, err := ghidraHeadlessInfo(headless)
	if err != nil {
		return nil
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil
	}
	root := filepath.Join(base, key)
	lockPath := root + ".lock"
	if !acquireGhidraCacheLock(lockPath) {
		return nil
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		_ = os.RemoveAll(lockPath)
		return nil
	}
	c := &ghidraProjectCache{root: root, lockPath: lockPath, key: key, headless: ident}
	if meta, ok := readGhidraCacheMeta(root); ok && meta.Format == ghidraCacheFormat && meta.Program != "" && meta.Headless == ident {
		c.program, c.reuse = meta.Program, true
		return c
	}
	_ = os.RemoveAll(root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		_ = os.RemoveAll(lockPath)
		return nil
	}
	return c
}

func acquireGhidraCacheLock(lockPath string) bool {
	if err := os.Mkdir(lockPath, 0o700); err == nil {
		return true
	}
	if info, err := os.Stat(lockPath); err == nil && time.Since(info.ModTime()) > ghidraCacheLockStale {
		_ = os.RemoveAll(lockPath)
		return os.Mkdir(lockPath, 0o700) == nil
	}
	return false
}

func readGhidraCacheMeta(root string) (ghidraCacheMeta, bool) {
	raw, err := os.ReadFile(filepath.Join(root, "meta.json"))
	if err != nil {
		return ghidraCacheMeta{}, false
	}
	var meta ghidraCacheMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return ghidraCacheMeta{}, false
	}
	return meta, true
}

func (c *ghidraProjectCache) close() {
	if c != nil && c.lockPath != "" {
		_ = os.RemoveAll(c.lockPath)
	}
}

func (c *ghidraProjectCache) reset() {
	_ = os.RemoveAll(c.root)
	_ = os.MkdirAll(c.root, 0o700)
	c.reuse = false
	c.program = ""
}

func (c *ghidraProjectCache) record(program string) {
	if c == nil || program == "" {
		return
	}
	c.program = program
	meta := ghidraCacheMeta{Format: ghidraCacheFormat, Program: program, Headless: c.headless}
	raw, err := json.Marshal(meta)
	if err != nil {
		return
	}
	metaPath := filepath.Join(c.root, "meta.json")
	if err := os.WriteFile(metaPath, raw, 0o600); err != nil {
		return
	}
	now := time.Now()
	_ = os.Chtimes(metaPath, now, now)
}

// pruneGhidraCache drops the least recently used projects past the cap, leaving
// the active key & any project another call is currently holding.
func pruneGhidraCache(base, keepKey string) {
	base = strings.TrimSpace(base)
	if base == "" {
		return
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	type candidate struct {
		key string
		mod time.Time
	}
	var candidates []candidate
	for _, e := range entries {
		if !e.IsDir() || e.Name() == keepKey {
			continue
		}
		if _, err := os.Stat(filepath.Join(base, e.Name()+".lock")); err == nil {
			continue
		}
		info, err := os.Stat(filepath.Join(base, e.Name(), "meta.json"))
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{key: e.Name(), mod: info.ModTime()})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].mod.After(candidates[j].mod) })
	keepOthers := ghidraCacheMaxProjects - 1
	if keepOthers < 0 {
		keepOthers = 0
	}
	if len(candidates) <= keepOthers {
		return
	}
	for _, c := range candidates[keepOthers:] {
		_ = os.RemoveAll(filepath.Join(base, c.key))
	}
}
