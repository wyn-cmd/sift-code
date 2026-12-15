package sift

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"reasonix/internal/contract/tool"
)

func testLedger(t *testing.T) (*ledger, string) {
	t.Helper()
	root := workspace(t)
	l := newLedger(root)
	n := 0
	l.now = func() time.Time { n++; return time.Date(2026, 12, 15, 9, 0, n, 0, time.UTC) }
	return l, root
}

func TestLedgerChainsEntriesAndVerifies(t *testing.T) {
	l, root := testLedger(t)
	for _, tl := range []string{"a", "b", "c"} {
		if err := l.append(LedgerEntry{Kind: LedgerTool, Tool: tl, Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	entries, check, err := ReadLedger(root)
	if err != nil || len(entries) != 3 || !check.Intact() {
		t.Fatalf("entries=%d check=%+v err=%v, want 3 intact", len(entries), check, err)
	}
	if entries[0].Prev != ledgerGenesis || entries[1].Prev != entries[0].Hash || check.Head != entries[2].Hash {
		t.Fatalf("entries are not chained: %+v", entries)
	}
}

func TestLedgerDetectsEditRemovalAndReorder(t *testing.T) {
	for name, mutate := range map[string]func(lines []string) []string{
		"edit":    func(l []string) []string { l[1] = strings.Replace(l[1], `"tool":"b"`, `"tool":"x"`, 1); return l },
		"remove":  func(l []string) []string { return append(l[:1:1], l[2:]...) },
		"reorder": func(l []string) []string { l[1], l[2] = l[2], l[1]; return l },
	} {
		t.Run(name, func(t *testing.T) {
			l, root := testLedger(t)
			for _, tl := range []string{"a", "b", "c"} {
				_ = l.append(LedgerEntry{Kind: LedgerTool, Tool: tl, Outcome: "ok"})
			}
			raw, _ := os.ReadFile(l.path())
			lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
			if err := os.WriteFile(l.path(), []byte(strings.Join(mutate(lines), "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, check, err := ReadLedger(root)
			if err != nil || check.Intact() || check.BrokenAt == 0 {
				t.Fatalf("check=%+v err=%v, want a broken chain", check, err)
			}
		})
	}
}

func TestLedgerRefusesToExtendACorruptTail(t *testing.T) {
	l, root := testLedger(t)
	_ = l.append(LedgerEntry{Kind: LedgerTool, Tool: "a", Outcome: "ok"})
	f, _ := os.OpenFile(l.path(), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("not json\n")
	f.Close()
	if _, check, _ := ReadLedger(root); check.Intact() {
		t.Fatal("a garbage line passed as intact")
	}
	if err := l.append(LedgerEntry{Kind: LedgerTool, Tool: "b"}); !errors.Is(err, ErrLedgerUnavailable) {
		t.Fatalf("append after a corrupt tail = %v, want ErrLedgerUnavailable so the chain is not extended silently", err)
	}
}

func TestLedgerConcurrentAppendsStayChained(t *testing.T) {
	l, root := testLedger(t)
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = l.append(LedgerEntry{Kind: LedgerTool, Tool: "t", Outcome: "ok"}) }()
	}
	wg.Wait()
	entries, check, _ := ReadLedger(root)
	if len(entries) != 40 || !check.Intact() {
		t.Fatalf("entries=%d check=%+v, want 40 intact", len(entries), check)
	}
}

func TestLedgerKeepsCredentialsOutOfTargets(t *testing.T) {
	l, root := testLedger(t)
	_ = l.append(LedgerEntry{Kind: LedgerTool, Tool: "nuclei_scan", Subject: "https://admin:hunter2@10.0.0.5/login"})
	raw, _ := os.ReadFile(l.path())
	if strings.Contains(string(raw), "hunter2") || !strings.Contains(string(raw), "https://***@10.0.0.5/login") {
		t.Fatalf("ledger = %s", raw)
	}
	if _, check, _ := ReadLedger(root); !check.Intact() {
		t.Fatal("redaction broke the hash chain")
	}
}

func TestLedgerAppendsStayChainedAcrossATailLongerThanOneRead(t *testing.T) {
	l, root := testLedger(t)
	for i := 0; i < 400; i++ {
		if err := l.append(LedgerEntry{Kind: LedgerTool, Tool: "t", Subject: strings.Repeat("x", 100), Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	if entries, check, _ := ReadLedger(root); len(entries) != 400 || !check.Intact() {
		t.Fatalf("entries=%d check=%+v", len(entries), check)
	}
}

func TestLedgerRefusesWhenItCannotBeWritten(t *testing.T) {
	l, root := testLedger(t)
	if err := os.WriteFile(filepath.Join(root, ".sift"), []byte("a file where a directory must be"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.append(LedgerEntry{Kind: LedgerTool, Tool: "a"}); !errors.Is(err, ErrLedgerUnavailable) {
		t.Fatalf("err = %v, want ErrLedgerUnavailable", err)
	}
}

type fixedApprover struct {
	allow bool
	err   error
	asked int
}

func (a *fixedApprover) ApproveActiveScan(context.Context, tool.ActiveScanRequest) (bool, error) {
	a.asked++
	return a.allow, a.err
}

func authFor(root string, eng EngagementSettings, now time.Time) scanAuth {
	return scanAuth{scanner: "nuclei_scan", cli: "nuclei", required: ErrNucleiApprovalRequired, denied: ErrNucleiDenied,
		h: scannerHost{root: root, eng: EngagementEndpoint{Settings: func() EngagementSettings { return eng }}, clock: func() time.Time { return now }}}
}

func lastAuth(t *testing.T, root string) LedgerEntry {
	t.Helper()
	entries, check, err := ReadLedger(root)
	if err != nil || !check.Intact() || len(entries) == 0 {
		t.Fatalf("ledger: %d entries, %+v, %v", len(entries), check, err)
	}
	e := entries[len(entries)-1]
	if e.Kind != LedgerAuth {
		t.Fatalf("last entry is %q, want an authorisation", e.Kind)
	}
	return e
}

func TestAuthorisationDecisionsAreRecordedBeforeTheyAreReturned(t *testing.T) {
	ip := []net.IP{net.ParseIP("10.20.0.5")}
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		scope   []string
		ctx     func() (context.Context, *fixedApprover)
		wantErr error
		auth    string
		outcome string
	}{
		{"in scope", []string{"10.20.0.0/24"}, func() (context.Context, *fixedApprover) { return context.Background(), nil }, nil, authInScope, "granted"},
		{"approved", nil, func() (context.Context, *fixedApprover) {
			a := &fixedApprover{allow: true}
			return tool.WithActiveScanApprover(context.Background(), a), a
		}, nil, authApproved, "granted"},
		{"declined", nil, func() (context.Context, *fixedApprover) {
			a := &fixedApprover{}
			return tool.WithActiveScanApprover(context.Background(), a), a
		}, ErrNucleiDenied, authDenied, "refused"},
		{"approval fails", nil, func() (context.Context, *fixedApprover) {
			a := &fixedApprover{err: errors.New("prompt closed")}
			return tool.WithActiveScanApprover(context.Background(), a), a
		}, ErrNucleiDenied, authDenied, "refused"},
		{"nobody to ask", nil, func() (context.Context, *fixedApprover) { return context.Background(), nil }, ErrNucleiApprovalRequired, authNoApprover, "refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := workspace(t)
			ctx, _ := tc.ctx()
			err := authoriseScan(ctx, authFor(root, EngagementSettings{Name: "Acme external", Reference: "SOW-1", AuthorisedBy: "A. Client"}, now), tc.scope, 20, "app.example.com", ip, "web")
			if !errors.Is(err, tc.wantErr) && !(tc.wantErr == nil && err == nil) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			e := lastAuth(t, root)
			if e.Auth != tc.auth || e.Outcome != tc.outcome || e.Subject != "app.example.com" || e.Engagement != "Acme external" || len(e.Addresses) != 1 {
				t.Fatalf("recorded %+v, want auth=%s outcome=%s", e, tc.auth, tc.outcome)
			}
		})
	}
}

func TestScanIsRefusedOutsideTheTestingWindowEvenInScope(t *testing.T) {
	ip := []net.IP{net.ParseIP("10.20.0.5")}
	eng := EngagementSettings{Reference: "SOW-1", AuthorisedBy: "A. Client", WindowStart: "2026-12-15", WindowEnd: "2026-12-16"}
	for name, tc := range map[string]struct {
		now  time.Time
		want bool
	}{
		"before": {time.Date(2026, 12, 14, 12, 0, 0, 0, time.Local), true},
		"during": {time.Date(2026, 12, 16, 12, 0, 0, 0, time.Local), false},
		"after":  {time.Date(2026, 12, 17, 0, 0, 1, 0, time.Local), true},
	} {
		t.Run(name, func(t *testing.T) {
			root := workspace(t)
			err := authoriseScan(context.Background(), authFor(root, eng, tc.now), []string{"10.20.0.0/24"}, 20, "10.20.0.5", ip, "web")
			if tc.want != errors.Is(err, ErrScanOutsideWindow) {
				t.Fatalf("err = %v, want outside-window=%v", err, tc.want)
			}
			if tc.want && lastAuth(t, root).Auth != authOutsideWindow {
				t.Fatal("the refusal was not recorded")
			}
		})
	}
}

func TestWindowThatCannotBeReadClosesInsteadOfOpening(t *testing.T) {
	for _, e := range []EngagementSettings{{WindowStart: "next tuesday"}, {WindowEnd: "2026-13-45"}, {WindowStart: "2026-12-20", WindowEnd: "2026-12-10"}} {
		if err := e.CheckWindow(time.Now()); !errors.Is(err, ErrScanOutsideWindow) {
			t.Errorf("%+v: err = %v, want ErrScanOutsideWindow", e, err)
		}
	}
	if err := (EngagementSettings{}).CheckWindow(time.Now()); err != nil {
		t.Errorf("no window set: err = %v, want none", err)
	}
}

func TestAScanWhoseDecisionCannotBeRecordedDoesNotRun(t *testing.T) {
	root := workspace(t)
	if err := os.WriteFile(filepath.Join(root, ".sift"), []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := authoriseScan(context.Background(), authFor(root, EngagementSettings{}, time.Now()), []string{"10.20.0.0/24"}, 20, "10.20.0.5", []net.IP{net.ParseIP("10.20.0.5")}, "web")
	if !errors.Is(err, ErrLedgerUnavailable) {
		t.Fatalf("err = %v, want ErrLedgerUnavailable: an unrecorded scan must not start", err)
	}
}

type stubTool struct {
	name string
	err  error
}

func (s stubTool) Name() string            { return s.name }
func (s stubTool) Description() string     { return "" }
func (s stubTool) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (s stubTool) ReadOnly() bool          { return true }
func (s stubTool) Execute(context.Context, json.RawMessage) (string, error) {
	return "out", s.err
}

func TestLedgeredToolRecordsCallsWithoutKeepingArguments(t *testing.T) {
	root := workspace(t)
	args := json.RawMessage(`{"target":"10.0.0.9","token":"hunter2-secret"}`)
	ok := ledgered{Tool: stubTool{name: "log_triage"}, root: root}
	bad := ledgered{Tool: stubTool{name: "yara_scan", err: errors.New("rules missing")}, root: root}
	if _, err := ok.Execute(context.Background(), args); err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Execute(context.Background(), args); err == nil {
		t.Fatal("the wrapped tool's error was swallowed")
	}
	entries, check, _ := ReadLedger(root)
	if len(entries) != 2 || !check.Intact() {
		t.Fatalf("entries=%d check=%+v", len(entries), check)
	}
	if entries[0].Outcome != "ok" || entries[0].Subject != "10.0.0.9" || len(entries[0].ArgsSHA256) != 64 || entries[1].Outcome != "error" || entries[1].Detail != "rules missing" {
		t.Fatalf("entries = %+v", entries)
	}
	raw, _ := os.ReadFile(newLedger(root).path())
	if strings.Contains(string(raw), "hunter2") {
		t.Fatal("an argument value reached the ledger")
	}
}

func TestEngagementLogReportsIntegrityAndFilters(t *testing.T) {
	l, root := testLedger(t)
	_ = l.append(LedgerEntry{Kind: LedgerTool, Tool: "log_triage", Subject: "auth.log", Outcome: "ok"})
	_ = l.append(LedgerEntry{Kind: LedgerAuth, Tool: "nuclei_scan", Subject: "app.example.com", Auth: authApproved, Outcome: "granted"})
	out, err := newEngagementLogTool(root).Execute(context.Background(), json.RawMessage(`{"kind":"auth"}`))
	if err != nil || !strings.Contains(out, "integrity: intact") || !strings.Contains(out, "app.example.com authorisation=approved") || strings.Contains(out, "auth.log") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	raw, _ := os.ReadFile(l.path())
	_ = os.WriteFile(l.path(), []byte(strings.Replace(string(raw), "log_triage", "log_edited", 1)), 0o600)
	out, _ = newEngagementLogTool(root).Execute(context.Background(), json.RawMessage(`{}`))
	if !strings.Contains(out, "BROKEN at entry 1") {
		t.Fatalf("a tampered ledger read as intact: %q", out)
	}
}
