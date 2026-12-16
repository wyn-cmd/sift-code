package sift

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	ledgerKeyFile  = "ledger.key"
	ledgerKeyBytes = 32
)

var (
	// ErrLedgerKeyOff means no key directory was configured, so keying is off.
	ErrLedgerKeyOff = errors.New("ledger keying is not configured")
	// ErrLedgerNoKey means no ledger key exists on this machine yet.
	ErrLedgerNoKey = errors.New("no ledger key exists on this machine yet")
	// ErrLedgerKeyExists refuses to replace a key without being told to.
	ErrLedgerKeyExists = errors.New("a ledger key already exists; replacing it makes entries keyed with the old one unverifiable")
	// ErrLedgerKeyInvalid means key text is not 32 bytes of hex.
	ErrLedgerKeyInvalid = errors.New("a ledger key is 64 hex characters")
)

var ledgerKeyDirs sync.Map // canonical workspace root -> key directory

// canonicalRoot is the one spelling of a workspace root that the key directory
// & the witness are filed under.
func canonicalRoot(root string) string {
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	return abs
}

// UseLedgerKeyDir says where the host keeps the HMAC key & witness records for
// one workspace's ledger, which must lie outside every workspace. "" turns keying off.
func UseLedgerKeyDir(root, dir string) {
	ledgerKeyDirs.Store(canonicalRoot(root), strings.TrimSpace(dir))
}

func keyDirFor(root string) string {
	dir, _ := ledgerKeyDirs.Load(canonicalRoot(root))
	s, _ := dir.(string)
	return s
}

func keyPath(dir string) string { return filepath.Join(dir, ledgerKeyFile) }

// ledgerKey returns the key, or nil when keying is off. With create it makes
// one on first use; without, a missing key is nil too.
func ledgerKey(dir string, create bool) ([]byte, error) {
	if dir == "" {
		return nil, nil
	}
	key, err := readLedgerKey(dir)
	if errors.Is(err, os.ErrNotExist) && create {
		return createLedgerKey(dir)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return key, err
}

func readLedgerKey(dir string) ([]byte, error) {
	raw, err := os.ReadFile(keyPath(dir))
	if err != nil {
		return nil, err
	}
	return parseLedgerKey(string(raw))
}

func parseLedgerKey(s string) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(key) != ledgerKeyBytes {
		return nil, ErrLedgerKeyInvalid
	}
	return key, nil
}

func createLedgerKey(dir string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, ledgerKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(keyPath(dir), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return readLedgerKey(dir)
	}
	if err != nil {
		return nil, err
	}
	_, werr := f.WriteString(hex.EncodeToString(key) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(keyPath(dir))
		return nil, werr
	}
	return key, nil
}

func ledgerMAC(key []byte, hash string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(hash))
	return hex.EncodeToString(m.Sum(nil))
}

// LedgerKeyInfo is what the key status command reports.
type LedgerKeyInfo struct {
	Dir, Path         string
	Present           bool
	WitnessSeq        int
	WitnessPresent    bool
	SigningKeyPresent bool
}

// LedgerKeyStatus reports the key & this workspace's witness without creating either.
func LedgerKeyStatus(root string) (LedgerKeyInfo, error) {
	dir := keyDirFor(root)
	if dir == "" {
		return LedgerKeyInfo{}, ErrLedgerKeyOff
	}
	info := LedgerKeyInfo{Dir: dir, Path: keyPath(dir)}
	if _, err := os.Stat(info.Path); err == nil {
		info.Present = true
	}
	w, err := readWitness(dir, root)
	if err != nil {
		return info, err
	}
	if w != nil {
		info.WitnessPresent, info.WitnessSeq = true, w.Seq
	}
	if _, err := os.Stat(signingKeyPath(dir)); err == nil {
		info.SigningKeyPresent = true
	}
	return info, nil
}

// ExportLedgerKey returns the key as hex, for a backup the user keeps elsewhere.
func ExportLedgerKey(dir string) (string, error) {
	if dir == "" {
		return "", ErrLedgerKeyOff
	}
	key, err := readLedgerKey(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrLedgerNoKey
	}
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(key), nil
}

// ImportLedgerKey installs a key from a backup. It never replaces an existing
// key unless force is set.
func ImportLedgerKey(dir, text string, force bool) error {
	if dir == "" {
		return ErrLedgerKeyOff
	}
	key, err := parseLedgerKey(text)
	if err != nil {
		return err
	}
	if _, err := os.Stat(keyPath(dir)); err == nil && !force {
		return ErrLedgerKeyExists
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(keyPath(dir), []byte(hex.EncodeToString(key)+"\n"), 0o600)
}

type ledgerWitness struct {
	Workspace string `json:"workspace"`
	Seq       int    `json:"seq"`
	Head      string `json:"head"`
	MAC       string `json:"mac,omitempty"`
}

// witnessPath names the record of what the host last wrote to one workspace's ledger.
func witnessPath(dir, root string) string {
	sum := sha256.Sum256([]byte(canonicalRoot(root)))
	return filepath.Join(dir, "witness", hex.EncodeToString(sum[:8])+".json")
}

func readWitness(dir, root string) (*ledgerWitness, error) {
	if dir == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(witnessPath(dir, root))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var w ledgerWitness
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("witness record %s: %w", witnessPath(dir, root), err)
	}
	return &w, nil
}

func writeWitness(dir, root string, seq int, head, mac string) error {
	raw, err := json.Marshal(ledgerWitness{Workspace: canonicalRoot(root), Seq: seq, Head: head, MAC: mac})
	if err != nil {
		return err
	}
	path := witnessPath(dir, root)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

// ForgetLedgerWitness drops the record of what the host last wrote to this
// workspace's ledger, after a deliberate reset of the ledger file.
func ForgetLedgerWitness(root string) error {
	dir := keyDirFor(root)
	if dir == "" {
		return ErrLedgerKeyOff
	}
	if err := os.Remove(witnessPath(dir, root)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(name, mode)
	}
	if werr == nil {
		werr = os.Rename(name, path)
	}
	if werr != nil {
		_ = os.Remove(name)
	}
	return werr
}

// verifyKeyed adds what the key & the witness say to a chain that already
// holds. A rewritten ledger fails its MACs without the key; one with its MACs
// stripped or its tail cut still fails the witness the host kept outside the workspace.
func verifyKeyed(root string, entries []LedgerEntry, check *LedgerCheck) {
	if !check.Intact() {
		return
	}
	for _, e := range entries {
		if e.MAC != "" {
			check.Keyed = true
			break
		}
	}
	dir := keyDirFor(root)
	key, err := ledgerKey(dir, false)
	if err != nil {
		check.BrokenAt, check.Problem = 1, "the ledger key is unreadable: "+err.Error()
		return
	}
	if key != nil && check.Keyed {
		if !verifyMACs(key, entries, check) {
			return
		}
		check.KeyChecked = true
	}
	w, err := readWitness(dir, root)
	if err != nil {
		check.BrokenAt, check.Problem = 1, err.Error()
		return
	}
	if w == nil {
		return
	}
	if w.Seq < 1 {
		check.BrokenAt, check.Problem = 1, fmt.Sprintf("the ledger witness has an invalid sequence number %d", w.Seq)
		return
	}
	if w.Seq > len(entries) || entries[w.Seq-1].Hash != w.Head || entries[w.Seq-1].MAC != w.MAC {
		check.BrokenAt = min(w.Seq, max(len(entries), 1))
		check.Problem = fmt.Sprintf("the ledger no longer contains entry %d as the host last wrote it: it was truncated or rewritten (after a deliberate reset, run: sift-code engagement key forget)", w.Seq)
		return
	}
	check.Witnessed = true
}

func verifyMACs(key []byte, entries []LedgerEntry, check *LedgerCheck) bool {
	sawMAC := false
	for i, e := range entries {
		switch {
		case e.MAC != "":
			sawMAC = true
			if !hmac.Equal([]byte(e.MAC), []byte(ledgerMAC(key, e.Hash))) {
				check.BrokenAt, check.Problem = i+1, fmt.Sprintf("entry %d was written without this machine's ledger key", i+1)
				return false
			}
		case sawMAC:
			check.BrokenAt, check.Problem = i+1, fmt.Sprintf("entry %d has no MAC after keyed entries: MACs were stripped", i+1)
			return false
		}
	}
	return true
}

// KeyState says in one line what keying adds to an intact chain.
func (c LedgerCheck) KeyState() string {
	var s string
	switch {
	case c.KeyChecked:
		s = "keyed: every MAC verifies against this machine's ledger key"
	case c.Keyed:
		s = "keyed, but the key is not on this machine, so the MACs were not checked"
	default:
		s = "not keyed: entries are chained, but no key vouches for them"
	}
	if c.Witnessed {
		s += "; matches the host's own record of what it last wrote"
	}
	return s
}
