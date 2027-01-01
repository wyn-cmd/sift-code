package builtin

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"reasonix/internal/contract/tool"
)

// ErrFileChangedSinceSeen marks a write_file refused because the file no longer
// holds what the agent last read or wrote there.
var ErrFileChangedSinceSeen = errors.New("file changed since the agent last saw it")

// ErrFileNotFullySeen marks a whole-file overwrite after an incomplete read.
var ErrFileNotFullySeen = fmt.Errorf("%w: not read in full", ErrFileChangedSinceSeen)

// FileViews is what one run's agent last saw of each file: the content a read
// returned it from, or what one of its own writes left there. write_file checks
// it so a whole-file overwrite cannot discard a change made since. A nil
// *FileViews records and checks nothing.
type FileViews struct {
	mu            sync.Mutex
	seen          map[string]fileView
	rendered      map[renderedKey]renderedEntry
	renderedLines map[string]renderedLineSet
}

type renderedLineSet struct {
	epoch  uint64
	hashes map[int][8]byte
}

const maxDedupLines = 4000

type renderedKey struct {
	path   string
	offset int
	limit  int
}

type renderedEntry struct {
	epoch uint64
	hash  [sha256.Size]byte
}

type fileView struct {
	content  [sha256.Size]byte
	complete bool
}

// NewFileViews returns an empty record.
func NewFileViews() *FileViews {
	return &FileViews{
		seen:     map[string]fileView{},
		rendered: map[renderedKey]renderedEntry{},
	}
}

func (v *FileViews) saw(path, content string) {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	clean := filepath.Clean(path)
	h := sha256.Sum256([]byte(content))
	if prev, ok := v.seen[clean]; ok && prev.content != h {
		v.dropRenderedLocked(clean)
	}
	v.seen[clean] = fileView{content: h, complete: true}
}

func (v *FileViews) dropRenderedLocked(clean string) {
	for k := range v.rendered {
		if k.path == clean {
			delete(v.rendered, k)
		}
	}
	delete(v.renderedLines, clean)
}

// CheckAndRecordRendered reports whether the exact rendered output for
// (path, offset, limit), or every numbered line it covers, was already
// returned to the model in the same context epoch, recording the new hashes
// otherwise.
func (v *FileViews) CheckAndRecordRendered(path string, offset, limit int, epoch uint64, output string) bool {
	if v == nil {
		return false
	}
	clean := filepath.Clean(path)
	key := renderedKey{path: clean, offset: offset, limit: limit}
	h := sha256.Sum256([]byte(output))
	v.mu.Lock()
	if v.rendered == nil {
		v.rendered = map[renderedKey]renderedEntry{}
	}
	if prev, ok := v.rendered[key]; ok && prev.epoch == epoch && prev.hash == h {
		v.mu.Unlock()
		return true
	}
	v.mu.Unlock()

	parsed, okLines := parseRenderedLineHashes(output)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.rendered == nil {
		v.rendered = map[renderedKey]renderedEntry{}
	}
	if prev, ok := v.rendered[key]; ok && prev.epoch == epoch && prev.hash == h {
		return true
	}
	if okLines && len(parsed) > 0 {
		if v.renderedLines == nil {
			v.renderedLines = map[string]renderedLineSet{}
		}
		existing, ok := v.renderedLines[clean]
		if ok && existing.epoch == epoch {
			allMatch, anyMismatch := matchRenderedLines(existing.hashes, parsed)
			if allMatch {
				v.rendered[key] = renderedEntry{epoch: epoch, hash: h}
				return true
			}
			if anyMismatch {
				// File changed on disk outside our write tools: drop stale
				// line and range entries for this path.
				v.dropRenderedLocked(clean)
				existing = renderedLineSet{epoch: epoch, hashes: make(map[int][8]byte, len(parsed))}
			}
		} else {
			existing = renderedLineSet{epoch: epoch, hashes: make(map[int][8]byte, len(parsed))}
		}
		if len(existing.hashes)+len(parsed) <= maxDedupLines {
			for lineNo, lh := range parsed {
				existing.hashes[lineNo] = lh
			}
			v.renderedLines[clean] = existing
		}
	}
	v.rendered[key] = renderedEntry{epoch: epoch, hash: h}
	return false
}

func matchRenderedLines(existing, parsed map[int][8]byte) (allMatch, anyMismatch bool) {
	allMatch = true
	for lineNo, lh := range parsed {
		prevHash, has := existing[lineNo]
		if !has {
			allMatch = false
			continue
		}
		if prevHash != lh {
			return false, true
		}
	}
	return allMatch, false
}

// parseRenderedLineHashes extracts 1-based line numbers and truncated SHA-256
// hashes from read_file's numbered output. Returns ok=false if the output is
// empty, exceeds maxDedupLines, or does not contain valid numbered lines.
func parseRenderedLineHashes(output string) (map[int][8]byte, bool) {
	lines := strings.Split(output, "\n")
	hashes := make(map[int][8]byte, min(len(lines), maxDedupLines))
	for _, raw := range lines {
		if raw == "" || strings.HasPrefix(raw, "[more lines below;") {
			break
		}
		arrow := strings.Index(raw, "→")
		if arrow <= 0 {
			return nil, false
		}
		lineNo, err := strconv.Atoi(strings.TrimLeft(raw[:arrow], " "))
		if err != nil || lineNo <= 0 || len(hashes) >= maxDedupLines {
			return nil, false
		}
		sum := sha256.Sum256([]byte(raw[arrow+len("→"):]))
		var h8 [8]byte
		copy(h8[:], sum[:8])
		hashes[lineNo] = h8
	}
	if len(hashes) == 0 {
		return nil, false
	}
	return hashes, true
}

func (v *FileViews) sawPartial(path string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	path = filepath.Clean(path)
	if _, ok := v.seen[path]; !ok {
		v.seen[path] = fileView{}
	}
}

// maxViewBytes bounds decoded content retained while rendering a read.
const maxViewBytes = 8 << 20

// Only a complete returned read can replace an earlier observation. A page,
// failed read or oversize input must not certify content the caller did not see.
func (v *FileViews) captureRead(path string, emit func(io.Reader, int, int) (string, error)) func(io.Reader, int, int) (string, error) {
	if v == nil {
		return emit
	}
	return func(src io.Reader, offset, limit int) (string, error) {
		if offset != 0 {
			out, err := emit(src, offset, limit)
			if err == nil {
				v.sawPartial(path)
			}
			return out, err
		}
		read := &fileViewRead{src: src}
		out, err := emit(read, offset, limit)
		if err != nil {
			return out, err
		}
		v.sawPartial(path)
		data := read.data
		if read.eof && len(data) <= maxViewBytes {
			lines := bytes.Count(data, []byte{'\n'})
			if len(data) > 0 && data[len(data)-1] != '\n' {
				lines++
			}
			if limit <= 0 || lines <= limit {
				v.saw(path, string(data))
			}
		}
		return out, nil
	}
}

type fileViewRead struct {
	src  io.Reader
	data []byte
	eof  bool
}

func (r *fileViewRead) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if remaining := maxViewBytes + 1 - len(r.data); remaining > 0 {
		r.data = append(r.data, p[:min(n, remaining)]...)
	}
	if err == io.EOF {
		r.eof = true
	}
	return n, err
}

// checkOverwrite refuses replacing current when the agent saw different
// content there. A file it has never seen is not refused: nothing it holds
// can be stale.
func (v *FileViews) checkOverwrite(path, current string) error {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	want, ok := v.seen[filepath.Clean(path)]
	v.mu.Unlock()
	if ok && !want.complete {
		lines := strings.Count(current, "\n")
		if current != "" && !strings.HasSuffix(current, "\n") {
			lines++
		}
		return fmt.Errorf("%w: write_file replaces all %d lines of %s; read it whole first (read_file with offset 0 and limit >= %d), or use edit_file for a targeted change", ErrFileNotFullySeen, lines, path, lines)
	}
	if !ok || want.content == sha256.Sum256([]byte(current)) {
		return nil
	}
	return fmt.Errorf("%w: %s was modified after you last read or wrote it, by the user or another process; read it again and apply your change to what it holds now", ErrFileChangedSinceSeen, path)
}

// BindFileViews returns t sharing views when t reads or writes whole files;
// other tools are returned unchanged.
func BindFileViews(t tool.Tool, views *FileViews) tool.Tool {
	switch x := t.(type) {
	case readFile:
		x.views = views
		return x
	case writeFile:
		x.views = views
		return x
	case editFile:
		x.views = views
		return x
	case multiEdit:
		x.views = views
		return x
	case deleteRange:
		x.views = views
		return x
	case deleteSymbol:
		x.views = views
		return x
	}
	return t
}
