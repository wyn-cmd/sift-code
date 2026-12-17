package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"reasonix/internal/contract/provider"
	"reasonix/internal/state/sessionstore"
	"reasonix/internal/state/store"
)

// A fold moves the earlier conversation into a file and leaves a pointer; the
// model that continues knows what it still needs, so it reads the archive
// itself instead of inheriting a digest.

// outputsDir is where content moved out of context is parked: beside the
// transcript when there is one, the archive the agent inherited otherwise, and
// failing both the scratch directory. read_file reaches all three.
func (a *contextWindow) outputsDir() string {
	if dir := store.SessionOutputsDir(a.sessionPath()); dir != "" {
		return dir
	}
	if root := strings.TrimSpace(a.archiveDir); root != "" {
		return filepath.Join(root, "outputs")
	}
	return sessionstore.ScratchOutputsDir()
}

// foldToArchive writes the fold verbatim and returns the pointer that stands
// in for it. The file is named by its content, so folding the same span twice
// finds the same file.
func (a *contextWindow) foldToArchive(fold []provider.Message, instructions string) (foldSummary, error) {
	res, _, _, _, _, err := a.writeFoldArchive(fold, instructions)
	return res, err
}

// foldArchiveWithSummary writes the verbatim archive first, then optionally
// invokes the configured compaction summarizer to generate a natural-language
// handoff summary alongside the archive pointer. Any summary failure is
// fail-open and leaves the archive-only pointer intact.
func (a *contextWindow) foldArchiveWithSummary(ctx context.Context, fold []provider.Message, instructions string) (foldSummary, error) {
	res, clean, path, indexPath, previous, err := a.writeFoldArchive(fold, instructions)
	if err != nil {
		return res, err
	}
	if a.svc.compactSummarizer == nil || a.svc.compactSummarizer.Provider == nil {
		return res, nil
	}
	priorSummary := archivePriorSummary(fold)
	summary, usage, ok := a.summarizeFold(ctx, fold, clean, priorSummary, instructions)
	res.Usage = usage
	res.RequestCount = 1
	if ok && summary != "" {
		res.Mode = CompactionModeSummarized
		res.Text = archivePointerWithSummary(path, len(fold), indexPath, previous, summary, instructions)
	}
	return res, nil
}

func (a *contextWindow) writeFoldArchive(fold []provider.Message, instructions string) (res foldSummary, clean []provider.Message, path, indexPath, previous string, err error) {
	res = foldSummary{Mode: CompactionModeArchived, Spans: 1, FoldTokens: a.summaryInputTokens(fold)}
	clean, previous = archiveFoldMessages(fold)
	body := renderTranscriptVerbatim(clean)
	if previous != "" {
		body = "Prior Archive: " + previous + "\n\n" + body
	}
	if strings.TrimSpace(body) == "" {
		return res, clean, "", "", previous, fmt.Errorf("archive: nothing to archive")
	}
	sum := sha256.Sum256([]byte(body))
	name := "fold-" + hex.EncodeToString(sum[:6]) + ".md"
	var werr error
	for _, dir := range []string{a.outputsDir(), sessionstore.ScratchOutputsDir()} {
		if dir == "" {
			continue
		}
		if werr = os.MkdirAll(dir, 0o755); werr == nil {
			path = filepath.Join(dir, name)
			if werr = os.WriteFile(path, []byte(body), 0o644); werr == nil {
				break
			}
		}
		path = ""
	}
	if path == "" {
		if werr == nil {
			werr = fmt.Errorf("nowhere to write")
		}
		return res, clean, "", "", previous, fmt.Errorf("archive: %w", werr)
	}
	indexPath = writeArchiveIndex(filepath.Dir(path), path, len(fold))
	res.Text = archivePointer(path, len(fold), indexPath, previous, instructions)
	return res, clean, path, indexPath, previous, nil
}

func archivePriorSummary(fold []provider.Message) string {
	prior := ""
	for _, m := range fold {
		if isCompactionSummary(m) {
			if s := extractPriorSummary(m.Content); s != "" {
				prior = s
			}
		}
	}
	return prior
}

// archiveFoldMessages drops prior pointer boilerplate from the archived body,
// keeping only one short link to the previous archive file.
func archiveFoldMessages(fold []provider.Message) ([]provider.Message, string) {
	clean := make([]provider.Message, 0, len(fold))
	previous := ""
	for _, m := range fold {
		if isCompactionSummary(m) {
			if p := summaryArchivePath(m.Content); p != "" {
				previous = p
			}
			continue
		}
		clean = append(clean, m)
	}
	return clean, previous
}

func summaryArchivePath(content string) string {
	for line := range strings.SplitSeq(content, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Archive: "); ok {
			if p := strings.TrimSpace(rest); p != "" {
				return p
			}
		}
	}
	return ""
}

// writeArchiveIndex keeps a one-line manifest of every archive so a later fold
// can be found in one lookup rather than by walking pointer links.
func writeArchiveIndex(dir, archive string, n int) string {
	indexPath := filepath.Join(dir, "archive-index.md")
	var entries []string
	if data, err := os.ReadFile(indexPath); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.HasPrefix(line, "- ") {
				entries = append(entries, line)
			}
		}
	}
	marker := "Archive: " + archive
	seen := false
	for _, entry := range entries {
		if strings.Contains(entry, marker) {
			seen = true
			break
		}
	}
	if !seen {
		entries = append(entries, fmt.Sprintf("- Archive: %s, %d message(s)", archive, n))
	}
	body := "# Archive index\n" + strings.Join(entries, "\n") + "\n"
	if err := os.WriteFile(indexPath, []byte(body), 0o644); err != nil {
		return ""
	}
	return indexPath
}

func archivePointer(path string, n int, indexPath, previous, instructions string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d earlier message(s) were moved out of this conversation to free context. They were archived, not summarized: the record is complete and verbatim.\n\n", n)
	fmt.Fprintf(&b, "Archive: %s\n", path)
	if indexPath != "" {
		fmt.Fprintf(&b, "Archive index: %s\n", indexPath)
	}
	if previous != "" {
		fmt.Fprintf(&b, "Prior Archive: %s\n", previous)
	}
	b.WriteString("\nStart with the Host progress record; only recover missing details from the archive. Search with grep for a name, path or keyword, call recall with a query, or read a targeted window with read_file rather than the whole file. Before you act, recover any missing goal, decisions, files touched and next step. Do not guess what it contains.")
	if focus := strings.TrimSpace(instructions); focus != "" {
		b.WriteString("\n\nWhat the user asked you to keep in focus: " + focus)
	}
	return b.String()
}

func archivePointerWithSummary(path string, n int, indexPath, previous, summary, instructions string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d earlier message(s) were moved out of this conversation to free context. The full verbatim record is archived below.\n\n", n)
	b.WriteString(compactSummaryHeading + "\n")
	b.WriteString(strings.TrimSpace(summary))
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Archive: %s\n", path)
	if indexPath != "" {
		fmt.Fprintf(&b, "Archive index: %s\n", indexPath)
	}
	if previous != "" {
		fmt.Fprintf(&b, "Prior Archive: %s\n", previous)
	}
	b.WriteString("\nStart with the summary above and the Host progress record; only recover missing exact details from the archive. Search with grep for a name, path or keyword, call recall with a query, or read a targeted window with read_file rather than the whole file. Do not guess details not shown here.")
	if focus := strings.TrimSpace(instructions); focus != "" {
		b.WriteString("\n\nWhat the user asked you to keep in focus: " + focus)
	}
	return b.String()
}
