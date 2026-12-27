package sift

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"reasonix/internal/base/filelock"
)

// LedgerRel is where the host records an engagement's activity, relative to the workspace.
const LedgerRel = ".sift/engagement/ledger.jsonl"

// ErrLedgerUnavailable means an authorisation could not be recorded, so the action it would have allowed is refused.
var ErrLedgerUnavailable = errors.New("engagement ledger cannot be written")

// LedgerEntry is one host-recorded fact. Hash chains it to the entry before it,
// so an edit or a deletion in the middle of the file is detectable.
type LedgerEntry struct {
	Seq           int      `json:"seq"`
	Time          string   `json:"time"`
	Kind          string   `json:"kind"`
	Tool          string   `json:"tool"`
	Subject       string   `json:"subject,omitempty"`
	ArgsSHA256    string   `json:"args_sha256,omitempty"`
	Outcome       string   `json:"outcome,omitempty"`
	Detail        string   `json:"detail,omitempty"`
	Auth          string   `json:"authorisation,omitempty"`
	Scope         []string `json:"scope,omitempty"`
	Addresses     []string `json:"addresses,omitempty"`
	Artifact      string   `json:"artifact,omitempty"`
	SHA256        string   `json:"sha256,omitempty"`
	Engagement    string   `json:"engagement,omitempty"`
	Package       string   `json:"package,omitempty"`
	Agent         string   `json:"agent,omitempty"`
	DurationMS    int64    `json:"duration_ms,omitempty"`
	RunID         string   `json:"run_id,omitempty"`
	AckName       string   `json:"acknowledged_by,omitempty"`
	Step          int      `json:"step,omitempty"`
	Args          string   `json:"args,omitempty"`
	Result        string   `json:"result,omitempty"`
	Output        string   `json:"output,omitempty"`
	OutputSHA256  string   `json:"output_sha256,omitempty"`
	ScopeDecision string   `json:"scope_decision,omitempty"`
	Model         string   `json:"model,omitempty"`
	Effort        string   `json:"effort,omitempty"`
	Provenance    string   `json:"provenance,omitempty"`
	Data          string   `json:"data,omitempty"`
	Prev          string   `json:"prev"`
	Hash          string   `json:"hash"`
	MAC           string   `json:"mac,omitempty"`
}

// Ledger entry kinds.
const (
	LedgerTool                = "tool"
	LedgerAuth                = "auth"
	LedgerArtifact            = "artifact"
	LedgerNote                = "note"
	LedgerAutomated           = "automated"
	LedgerStep                = "step"
	LedgerAttempt             = "attempt"
	LedgerHypothesis          = "hypothesis"
	LedgerAsset               = "asset"
	LedgerFact                = "fact"
	LedgerObservationNegative = "observation_negative"
	LedgerCoverage            = "coverage"
	LedgerEvidence            = "evidence"
	LedgerFinding             = "finding"
	LedgerRetest              = "retest"
	LedgerThreatModel         = "threat_model"
	LedgerThreatModelAmend    = "threat_model_amendment"
	LedgerTestObject          = "test_object"
)

const ledgerNoteMax = 500

// LedgerCheck is the result of re-deriving the chain.
type LedgerCheck struct {
	Entries int
	Head    string
	// Keyed is set when an entry carries a MAC, KeyChecked when this machine's key verified them,
	// Witnessed when the host's own record of its last write matches.
	Keyed, KeyChecked, Witnessed bool
	// BrokenAt is the sequence number of the first entry that does not follow
	// from the one before it, or 0 when the chain is intact.
	BrokenAt int
	Problem  string
}

// Intact reports whether every entry chains to its predecessor.
func (c LedgerCheck) Intact() bool { return c.BrokenAt == 0 && c.Problem == "" }

const ledgerGenesis = "genesis"

var ledgerLocks sync.Map // ledger path -> *sync.Mutex

type ledger struct {
	root string
	now  func() time.Time
	eng  func() EngagementSettings
}

func newLedger(root string) *ledger { return &ledger{root: root, now: time.Now} }

func (l *ledger) path() string { return filepath.Join(l.root, filepath.FromSlash(LedgerRel)) }

func entryHash(e LedgerEntry) string {
	e.Hash, e.MAC = "", ""
	raw, _ := json.Marshal(e)
	sum := sha256.Sum256(append([]byte(e.Prev+"\n"), raw...))
	return hex.EncodeToString(sum[:])
}

const ledgerLockWait = 5 * time.Second

// append stamps & chains e, then writes it as one line. The two locks make the
// read of the last entry & the write one step across threads & across processes.
func (l *ledger) append(e LedgerEntry) error {
	_, err := l.appendSeq(e)
	return err
}

func (l *ledger) appendSeq(e LedgerEntry) (int, error) {
	mu, _ := ledgerLocks.LoadOrStore(l.path(), &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	if err := os.MkdirAll(filepath.Dir(l.path()), 0o755); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrLedgerUnavailable, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), ledgerLockWait)
	defer cancel()
	release, err := filelock.Acquire(ctx, l.path()+".lock")
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrLedgerUnavailable, err)
	}
	defer release()
	last, err := lastLedgerEntry(l.path())
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrLedgerUnavailable, err)
	}
	e.Seq, e.Prev = last.Seq+1, ledgerGenesis
	if last.Hash != "" {
		e.Prev = last.Hash
	}
	e.Subject = redactSubject(e.Subject)
	e.Time = l.now().UTC().Format(time.RFC3339)
	if l.eng != nil {
		e.Engagement = l.eng().Name
	}
	e.Hash = entryHash(e)
	dir := keyDirFor(l.root)
	key, err := ledgerKey(dir, true)
	if err != nil {
		return 0, fmt.Errorf("%w: ledger key: %w", ErrLedgerUnavailable, err)
	}
	if key != nil {
		e.MAC = ledgerMAC(key, e.Hash)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrLedgerUnavailable, err)
	}
	f, err := os.OpenFile(l.path(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrLedgerUnavailable, err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrLedgerUnavailable, err)
	}
	if dir != "" {
		_ = writeWitness(dir, l.root, e.Seq, e.Hash, e.MAC)
	}
	return e.Seq, nil
}

const ledgerTailBytes = 64 << 10

// lastLedgerEntry reads only the end of the file, so an append costs the same
// however long the engagement has run. An entry is far smaller than the tail.
func lastLedgerEntry(path string) (LedgerEntry, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return LedgerEntry{}, nil
	}
	if err != nil {
		return LedgerEntry{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return LedgerEntry{}, err
	}
	if info.Size() == 0 {
		return LedgerEntry{}, nil
	}
	n := min(info.Size(), ledgerTailBytes)
	tail := make([]byte, n)
	if _, err := f.ReadAt(tail, info.Size()-n); err != nil {
		return LedgerEntry{}, err
	}
	tail = bytes.TrimRight(tail, "\n")
	if i := bytes.LastIndexByte(tail, '\n'); i >= 0 {
		tail = tail[i+1:]
	}
	var e LedgerEntry
	if json.Unmarshal(tail, &e) != nil || e.Hash == "" {
		return LedgerEntry{}, errors.New("the last ledger line is not an entry; verify the ledger before adding to it")
	}
	return e, nil
}

var urlUserinfo = regexp.MustCompile(`://[^/@\s]+@`)

// redactSubject removes credentials embedded in a URL before it is written down.
func redactSubject(s string) string { return urlUserinfo.ReplaceAllString(s, "://***@") }

// AppendLedgerNote records something a person wants on the engagement record,
// such as a scope change the client agreed by phone. It is capped & marked as the tester's own words.
func AppendLedgerNote(root, text string) error {
	text = oneLine(cleanText(text), ledgerNoteMax)
	if strings.TrimSpace(text) == "" {
		return errors.New("a note needs some text")
	}
	return newLedger(root).append(LedgerEntry{Kind: LedgerNote, Tool: "tester", Detail: text})
}

// artifactFor records a file the host wrote, with the hash of what it wrote, & names the agent
// that made the call under ctx.
func (l *ledger) artifactFor(ctx context.Context, tool, subject, rel string, content []byte) {
	sum := sha256.Sum256(content)
	e := LedgerEntry{Kind: LedgerArtifact, Tool: tool, Subject: subject, Artifact: filepath.ToSlash(rel), SHA256: hex.EncodeToString(sum[:]), Agent: callerLabel(ctx)}
	applyAutomatedIdentity(ctx, &e)
	_ = l.append(e)
}

// ReadLedger returns every entry in the workspace's ledger & whether the chain holds.
func ReadLedger(root string) ([]LedgerEntry, LedgerCheck, error) {
	entries, check, err := readLedgerFile(newLedger(root).path())
	if err == nil {
		verifyKeyed(root, entries, &check)
	}
	return entries, check, err
}

func readLedgerFile(path string) ([]LedgerEntry, LedgerCheck, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, LedgerCheck{Head: ledgerGenesis}, nil
	}
	if err != nil {
		return nil, LedgerCheck{}, err
	}
	defer f.Close()
	var entries []LedgerEntry
	check := LedgerCheck{Head: ledgerGenesis}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	prev := ledgerGenesis
	for n := 1; sc.Scan(); n++ {
		var e LedgerEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			check.BrokenAt, check.Problem = n, fmt.Sprintf("line %d is not a ledger entry", n)
			return entries, check, nil
		}
		entries = append(entries, e)
		switch {
		case check.Intact() && e.Seq != n:
			check.BrokenAt, check.Problem = n, fmt.Sprintf("entry %d has sequence %d: an entry was removed or reordered", n, e.Seq)
		case check.Intact() && e.Prev != prev:
			check.BrokenAt, check.Problem = n, fmt.Sprintf("entry %d does not follow entry %d", n, n-1)
		case check.Intact() && entryHash(e) != e.Hash:
			check.BrokenAt, check.Problem = n, fmt.Sprintf("entry %d was edited after it was written", n)
		}
		prev = e.Hash
	}
	check.Entries, check.Head = len(entries), prev
	return entries, check, sc.Err()
}
