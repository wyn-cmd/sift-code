package sift

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

// useKeyDir turns ledger keying on for one workspace, in a directory outside it.
func useKeyDir(t *testing.T, root string) string {
	t.Helper()
	dir := filepath.Join(testenv.TempDir(t), "engagement")
	UseLedgerKeyDir(root, dir)
	return dir
}

func appendN(t *testing.T, l *ledger, names ...string) {
	t.Helper()
	for _, n := range names {
		if err := l.append(LedgerEntry{Kind: LedgerTool, Tool: n, Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
}

// rewriteLedger is what someone who can write the workspace but holds no key can do: edit the
// entries, then recompute every sequence number, link & hash so the plain chain still holds.
func rewriteLedger(t *testing.T, l *ledger, mutate func([]LedgerEntry) []LedgerEntry) {
	t.Helper()
	entries, _, err := readLedgerFile(l.path())
	if err != nil {
		t.Fatal(err)
	}
	entries = mutate(entries)
	var out strings.Builder
	prev := ledgerGenesis
	for i := range entries {
		entries[i].Seq, entries[i].Prev = i+1, prev
		entries[i].Hash = entryHash(entries[i])
		prev = entries[i].Hash
		line, _ := json.Marshal(entries[i])
		out.Write(append(line, '\n'))
	}
	if err := os.WriteFile(l.path(), []byte(out.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestKeyedLedgerWritesMACsAndVerifiesThem(t *testing.T) {
	l, root := testLedger(t)
	dir := useKeyDir(t, root)
	appendN(t, l, "a", "b", "c")
	entries, check, err := ReadLedger(root)
	if err != nil || !check.Intact() || !check.Keyed || !check.KeyChecked || !check.Witnessed {
		t.Fatalf("check=%+v err=%v, want intact, keyed, checked & witnessed", check, err)
	}
	for i, e := range entries {
		if len(e.MAC) != 64 {
			t.Errorf("entry %d MAC = %q, want 64 hex characters", i+1, e.MAC)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, ledgerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if key, err := hex.DecodeString(strings.TrimSpace(string(raw))); err != nil || len(key) != 32 {
		t.Errorf("key file holds %q, want 32 bytes of hex", raw)
	}
	if info, _ := os.Stat(filepath.Join(dir, ledgerKeyFile)); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v, want 0600", info.Mode().Perm())
	}
	if !strings.Contains(check.KeyState(), "every MAC verifies") {
		t.Errorf("KeyState = %q", check.KeyState())
	}
}

func TestKeyedLedgerCatchesARewriteMadeWithoutTheKey(t *testing.T) {
	l, root := testLedger(t)
	useKeyDir(t, root)
	appendN(t, l, "a", "b", "c")
	rewriteLedger(t, l, func(e []LedgerEntry) []LedgerEntry { e[1].Tool = "forged"; return e })
	_, check, err := ReadLedger(root)
	if err != nil || check.Intact() || check.BrokenAt != 2 || !strings.Contains(check.Problem, "without this machine's ledger key") {
		t.Fatalf("check=%+v err=%v, want broken at entry 2 for a missing key", check, err)
	}
}

func TestKeyedLedgerCatchesStrippedMACsAndACutTail(t *testing.T) {
	cases := map[string]struct {
		mutate func([]LedgerEntry) []LedgerEntry
		want   string
	}{
		"every MAC stripped": {func(e []LedgerEntry) []LedgerEntry {
			for i := range e {
				e[i].MAC = ""
			}
			return e
		}, "truncated or rewritten"},
		"later MACs stripped": {func(e []LedgerEntry) []LedgerEntry { e[2].MAC = ""; return e }, "MACs were stripped"},
		"tail cut":            {func(e []LedgerEntry) []LedgerEntry { return e[:2] }, "truncated or rewritten"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l, root := testLedger(t)
			useKeyDir(t, root)
			appendN(t, l, "a", "b", "c")
			rewriteLedger(t, l, c.mutate)
			_, check, err := ReadLedger(root)
			if err != nil || check.Intact() || !strings.Contains(check.Problem, c.want) {
				t.Fatalf("check=%+v err=%v, want a break mentioning %q", check, err, c.want)
			}
		})
	}
}

func TestKeyedLedgerWithoutItsKeyChecksOnlyTheChain(t *testing.T) {
	l, root := testLedger(t)
	dir := useKeyDir(t, root)
	appendN(t, l, "a", "b")
	if err := os.Remove(filepath.Join(dir, ledgerKeyFile)); err != nil {
		t.Fatal(err)
	}
	_, check, err := ReadLedger(root)
	if err != nil || !check.Intact() || !check.Keyed || check.KeyChecked || !check.Witnessed {
		t.Fatalf("check=%+v err=%v, want intact, keyed, unchecked, witnessed", check, err)
	}
	if !strings.Contains(check.KeyState(), "key is not on this machine") {
		t.Errorf("KeyState = %q", check.KeyState())
	}
}

func TestLedgerStaysUnkeyedWhenNoKeyDirIsSet(t *testing.T) {
	l, root := testLedger(t)
	appendN(t, l, "a")
	entries, check, err := ReadLedger(root)
	if err != nil || !check.Intact() || check.Keyed || entries[0].MAC != "" || !strings.HasPrefix(check.KeyState(), "not keyed") {
		t.Fatalf("entries=%+v check=%+v err=%v, want an unkeyed, intact ledger", entries, check, err)
	}
}

func TestALedgerStartedUnkeyedCanBecomeKeyed(t *testing.T) {
	l, root := testLedger(t)
	appendN(t, l, "a", "b")
	useKeyDir(t, root)
	appendN(t, l, "c", "d")
	entries, check, err := ReadLedger(root)
	if err != nil || !check.Intact() || !check.KeyChecked || entries[0].MAC != "" || entries[3].MAC == "" {
		t.Fatalf("entries=%+v check=%+v err=%v, want legacy entries unkeyed & later ones keyed", entries, check, err)
	}
}

func TestLedgerRefusesToWriteWhenItsKeyCannotBeMade(t *testing.T) {
	notADir := filepath.Join(testenv.TempDir(t), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, root := testLedger(t)
	UseLedgerKeyDir(root, filepath.Join(notADir, "engagement"))
	if err := l.append(LedgerEntry{Kind: LedgerTool, Tool: "a"}); !errors.Is(err, ErrLedgerUnavailable) {
		t.Fatalf("err = %v, want ErrLedgerUnavailable, so the action it would record does not run", err)
	}
}

func TestLedgerKeyExportImportAndForget(t *testing.T) {
	l, root := testLedger(t)
	dir := useKeyDir(t, root)
	if _, err := ExportLedgerKey(dir); !errors.Is(err, ErrLedgerNoKey) {
		t.Fatalf("export before a key exists: %v", err)
	}
	appendN(t, l, "a", "b")
	key, err := ExportLedgerKey(dir)
	if err != nil || len(key) != 64 {
		t.Fatalf("export = %q, %v", key, err)
	}
	if err := ImportLedgerKey(dir, key, false); !errors.Is(err, ErrLedgerKeyExists) {
		t.Errorf("import over a key: %v, want ErrLedgerKeyExists", err)
	}
	if err := ImportLedgerKey(dir, "not hex", true); !errors.Is(err, ErrLedgerKeyInvalid) {
		t.Errorf("import of garbage: %v, want ErrLedgerKeyInvalid", err)
	}

	restored := filepath.Join(testenv.TempDir(t), "restored")
	if err := ImportLedgerKey(restored, key+"\n", false); err != nil {
		t.Fatal(err)
	}
	UseLedgerKeyDir(root, restored)
	_, check, err := ReadLedger(root)
	if err != nil || !check.Intact() || !check.KeyChecked || check.Witnessed {
		t.Fatalf("restored machine: check=%+v err=%v, want the backup key to verify the MACs with no witness", check, err)
	}

	l2, root2 := testLedger(t)
	useKeyDir(t, root2)
	appendN(t, l2, "a", "b", "c")
	rewriteLedger(t, l2, func(e []LedgerEntry) []LedgerEntry { return e[:1] })
	if _, check, _ := ReadLedger(root2); check.Intact() {
		t.Fatal("a cut ledger must break against the witness")
	}
	if err := ForgetLedgerWitness(root2); err != nil {
		t.Fatal(err)
	}
	if _, check, _ := ReadLedger(root2); !check.Intact() || check.Witnessed {
		t.Fatalf("after forget: %+v, want intact & unwitnessed", check)
	}
	info, err := LedgerKeyStatus(root2)
	if err != nil || !info.Present || info.WitnessPresent {
		t.Errorf("status = %+v, %v", info, err)
	}
}

func TestKeyingIsPerWorkspace(t *testing.T) {
	l1, root1 := testLedger(t)
	l2, root2 := testLedger(t)
	dir := useKeyDir(t, root1)
	appendN(t, l1, "a")
	appendN(t, l2, "a")
	if _, check, _ := ReadLedger(root2); check.Keyed {
		t.Errorf("a workspace with no key directory must stay unkeyed: %+v", check)
	}
	if _, err := os.Stat(filepath.Join(dir, ledgerKeyFile)); err != nil {
		t.Errorf("the keyed workspace must have made its key: %v", err)
	}
}

func TestEngagementLogStatesTheKeying(t *testing.T) {
	l, root := testLedger(t)
	useKeyDir(t, root)
	appendN(t, l, "a")
	text, intact, err := RenderLedger(root, 10)
	if err != nil || !intact || !strings.Contains(text, "keyed: every MAC verifies") {
		t.Fatalf("intact=%t err=%v text:\n%s", intact, err, text)
	}
}

func TestKeyingOffReportsItself(t *testing.T) {
	if _, err := LedgerKeyStatus(testenv.TempDir(t)); !errors.Is(err, ErrLedgerKeyOff) {
		t.Errorf("status with keying off: %v", err)
	}
	if _, err := ExportLedgerKey(""); !errors.Is(err, ErrLedgerKeyOff) {
		t.Errorf("export with keying off: %v", err)
	}
}
