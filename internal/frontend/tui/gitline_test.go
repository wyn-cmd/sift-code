package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"reasonix/internal/base/i18n"
)

func (k *recordingKernel) gitReply() map[string]any {
	return map[string]any{"repo": true, "name": "demo", "branch": "feat/x", "added": 4, "removed": 1, "untracked": 3}
}

func footerPlain(m *model) []string {
	rows := m.statusBlock()
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = ansi.Strip(r)
	}
	return out
}

func TestFooterShowsWorkspaceBranchAndDirtBesideTheTelemetry(t *testing.T) {
	m, k := testModel(t)
	k.git = true
	m.status.Label = "deepseek-flash"
	m.status.Used, m.status.Window = 12000, 64000
	m.compaction = Compaction{Ratio: 0.8}
	m.now = func() time.Time { return time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC) }
	run(m, m.fetchMeters())
	if !strings.Contains(strings.Join(k.seen(), "\n"), "GET /workspace/git") {
		t.Fatal("the footer never asked the kernel for the work tree")
	}
	box := m.composerLines()
	top := ansi.Strip(box[0])
	if !strings.Contains(top, "deepseek-flash · demo@feat/x  +4 -1 ?3") || !strings.Contains(top, "10:30") {
		t.Fatalf("top border should show model, git identity, and time, got %q", top)
	}
	bottom := ansi.Strip(box[len(box)-1])
	wantTel := strings.TrimSpace(strings.Join(footerPlainGroups(m), "  "))
	if !strings.Contains(bottom, wantTel) {
		t.Fatalf("bottom border should show telemetry %q, got %q", wantTel, bottom)
	}
	if rows := footerPlain(m); len(rows) != 1 {
		t.Fatalf("footer under the prompt box should be a single line, got %d: %q", len(rows), rows)
	}
}

func TestComposerBoxAndFooterStayAlignedAtNarrowWidth(t *testing.T) {
	m, _ := testModel(t)
	m.status.Label = "deepseek-flash"
	m.status.Used, m.status.Window = 12000, 64000
	m.compaction = Compaction{Ratio: 0.8}
	m.git = GitInfo{Repo: true, Name: "sift-code", Branch: "main", Added: 39, Removed: 6}
	m.now = func() time.Time { return time.Date(2026, 12, 17, 10, 31, 0, 0, time.UTC) }
	for _, w := range []int{50, 24} {
		m.Update(tea.WindowSizeMsg{Width: w, Height: 24})
		maxW := w - 1
		for _, r := range append(m.composerLines(), m.statusBlock()...) {
			if vw := ansi.StringWidth(ansi.Strip(r)); vw > maxW {
				t.Fatalf("width %d: row exceeds %d cells (%d): %q", w, maxW, vw, ansi.Strip(r))
			}
		}
		if rows := footerPlain(m); len(rows) != 1 {
			t.Fatalf("width %d: footer should stay 1 line, got %d: %q", w, len(rows), rows)
		}
	}
}

func footerPlainGroups(m *model) []string {
	var out []string
	for _, g := range m.telemetry() {
		out = append(out, ansi.Strip(g))
	}
	return out
}

func TestFooterCompactionReadsAsCompactLeftToTheThreshold(t *testing.T) {
	m, _ := testModel(t)
	m.status.Used, m.status.Window = 12800, 64000
	m.compaction = Compaction{Ratio: 0.8}
	got := strings.Join(footerPlainGroups(m), "  ")
	want := i18n.M.ChatStatusCompactLabel + " 60%"
	if !strings.Contains(got, want) {
		t.Fatalf("telemetry %q lacks %q", got, want)
	}
	if strings.Contains(i18n.M.ChatStatusCompactLabel, "TO ") || strings.Contains(i18n.M.ChatStatusCompactLabel, "距") {
		t.Fatalf("the label is 1.x's bare word, got %q", i18n.M.ChatStatusCompactLabel)
	}
}

func TestFooterWithoutAGitWorkTreeKeepsTheTelemetryAlone(t *testing.T) {
	m, _ := testModel(t)
	m.status.Used, m.status.Window = 12000, 64000
	run(m, m.fetchMeters())
	for _, r := range footerPlain(m) {
		if strings.Contains(r, "@") {
			t.Fatalf("no repository, no identity: %q", r)
		}
	}
}

func TestFooterDirtMarkersOmitZeroes(t *testing.T) {
	m, _ := testModel(t)
	m.git = GitInfo{Repo: true, Name: "demo", Branch: "main"}
	if got := ansi.Strip(m.gitText()); got != "demo@main" {
		t.Fatalf("clean tree: %q", got)
	}
	m.git.Untracked = 2
	if got := ansi.Strip(m.gitText()); got != "demo@main  ?2" {
		t.Fatalf("untracked only: %q", got)
	}
}
