package sift

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ReportSigSuffix is appended to a report's name for the file holding its signature.
const ReportSigSuffix = ".sift-sig.json"

const reportSigningKeyFile = "report-signing.key"

var (
	// ErrReportNotSigned means a signed report has no signature file beside it.
	ErrReportNotSigned = errors.New("no signature file beside the report")
	// ErrReportLedgerBroken refuses to endorse a report whose ledger no longer verifies.
	ErrReportLedgerBroken = errors.New("the engagement ledger does not verify, so the report is not signed")
	// ErrReportKeyNotFound means no signing key exists on this machine yet.
	ErrReportKeyNotFound = errors.New("no report signing key exists on this machine yet")
)

// reportSigPayload is what the signature covers: the report's hash, plus the
// ledger head it was written from & who signed it.
type reportSigPayload struct {
	Version    int    `json:"v"`
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	SignedAt   string `json:"signed_at"`
	SignedBy   string `json:"signed_by,omitempty"`
	LedgerHead string `json:"ledger_head,omitempty"`
	KeyID      string `json:"key_id"`
}

type reportSigFile struct {
	Algorithm string           `json:"algorithm"`
	Payload   reportSigPayload `json:"payload"`
	PublicKey string           `json:"public_key"`
	Signature string           `json:"signature"`
}

// ReportSigResult is what verifying a signed report found.
type ReportSigResult struct {
	File          string
	KeyID         string
	SignedAt      string
	SignedBy      string
	LedgerHead    string
	FileMatches   bool
	SignatureOK   bool
	KeyTrusted    bool
	TrustedSource string
}

// OK reports whether the report is the file that was signed, by a key the caller trusts.
func (r ReportSigResult) OK() bool { return r.FileMatches && r.SignatureOK && r.KeyTrusted }

func keyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func signingKeyPath(dir string) string { return filepath.Join(dir, reportSigningKeyFile) }

func loadSigningKey(dir string, create bool) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(signingKeyPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, ErrReportKeyNotFound
		}
		return createSigningKey(dir)
	}
	if err != nil {
		return nil, err
	}
	return parseSigningKey(string(raw))
}

func parseSigningKey(s string) (ed25519.PrivateKey, error) {
	seed, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrLedgerKeyInvalid
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func createSigningKey(dir string) (ed25519.PrivateKey, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(signingKeyPath(dir), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return loadSigningKey(dir, false)
	}
	if err != nil {
		return nil, err
	}
	_, werr := f.WriteString(hex.EncodeToString(seed) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(signingKeyPath(dir))
		return nil, werr
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ReportSigningPublicKey returns the public half as hex, for a reader to keep &
// check later signatures against. It creates the key on first use.
func ReportSigningPublicKey(dir string) (string, error) {
	if dir == "" {
		return "", ErrLedgerKeyOff
	}
	priv, err := loadSigningKey(dir, true)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey)), nil
}

// ExportReportSigningKey returns the signing seed as hex, for the user's own backup.
func ExportReportSigningKey(dir string) (string, error) {
	if dir == "" {
		return "", ErrLedgerKeyOff
	}
	raw, err := os.ReadFile(signingKeyPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrReportKeyNotFound
	}
	if err != nil {
		return "", err
	}
	if _, err := parseSigningKey(string(raw)); err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// ImportReportSigningKey installs a signing key from a backup, never replacing one unless forced.
func ImportReportSigningKey(dir, text string, force bool) error {
	if dir == "" {
		return ErrLedgerKeyOff
	}
	priv, err := parseSigningKey(text)
	if err != nil {
		return err
	}
	if _, err := os.Stat(signingKeyPath(dir)); err == nil && !force {
		return ErrLedgerKeyExists
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(signingKeyPath(dir), []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600)
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s is not a regular file", path)
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// SignReport signs the report at path with the user's signing key & writes the
// signature beside it. root's ledger must verify, so a report is never endorsed
// over a record that has been tampered with. A person runs this; no tool does.
func SignReport(dir, root, path, signedBy string, now time.Time) (string, error) {
	if dir == "" {
		return "", ErrLedgerKeyOff
	}
	if strings.HasSuffix(path, ReportSigSuffix) {
		return "", errors.New("that is a signature file, not a report")
	}
	entries, check, err := ReadLedger(root)
	if err != nil {
		return "", err
	}
	if !check.Intact() {
		return "", fmt.Errorf("%w: entry %d: %s", ErrReportLedgerBroken, check.BrokenAt, check.Problem)
	}
	sum, size, err := hashFile(path)
	if err != nil {
		return "", err
	}
	priv, err := loadSigningKey(dir, true)
	if err != nil {
		return "", err
	}
	pub := priv.Public().(ed25519.PublicKey)
	p := reportSigPayload{Version: 1, File: filepath.Base(path), SHA256: sum, Size: size, SignedAt: now.UTC().Format(time.RFC3339),
		SignedBy: oneLine(cleanText(signedBy), 120), KeyID: keyID(pub)}
	if len(entries) > 0 {
		p.LedgerHead = check.Head
	}
	msg, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	out, err := json.MarshalIndent(reportSigFile{Algorithm: "ed25519", Payload: p, PublicKey: hex.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}, "", "  ")
	if err != nil {
		return "", err
	}
	sigPath := path + ReportSigSuffix
	if err := writeFileAtomic(sigPath, append(out, '\n'), 0o644); err != nil {
		return "", err
	}
	_ = AppendLedgerNote(root, fmt.Sprintf("report %s signed by key %s; sha256 %s", p.File, p.KeyID, sum))
	return sigPath, nil
}

// VerifyReport checks a report against its signature file. A signature proves
// the key holder signed that hash, so trustedKeys must hold the public key the
// reader already trusts; the key inside the signature file is not evidence.
func VerifyReport(path string, trustedKeys map[string]string) (ReportSigResult, error) {
	raw, err := os.ReadFile(path + ReportSigSuffix)
	if errors.Is(err, os.ErrNotExist) {
		return ReportSigResult{}, ErrReportNotSigned
	}
	if err != nil {
		return ReportSigResult{}, err
	}
	var sf reportSigFile
	if err := json.Unmarshal(raw, &sf); err != nil || sf.Algorithm != "ed25519" || sf.Payload.Version != 1 {
		return ReportSigResult{}, errors.New("the signature file is not a sift-code report signature")
	}
	pub, err := hex.DecodeString(sf.PublicKey)
	sig, serr := base64.StdEncoding.DecodeString(sf.Signature)
	if err != nil || serr != nil || len(pub) != ed25519.PublicKeySize {
		return ReportSigResult{}, errors.New("the signature file is damaged")
	}
	res := ReportSigResult{File: sf.Payload.File, KeyID: sf.Payload.KeyID, SignedAt: sf.Payload.SignedAt, SignedBy: sf.Payload.SignedBy, LedgerHead: sf.Payload.LedgerHead}
	msg, err := json.Marshal(sf.Payload)
	if err != nil {
		return res, err
	}
	res.SignatureOK = ed25519.Verify(pub, msg, sig) && keyID(pub) == sf.Payload.KeyID
	sum, _, err := hashFile(path)
	if err != nil {
		return res, err
	}
	res.FileMatches = sum == sf.Payload.SHA256
	for source, trusted := range trustedKeys {
		if strings.EqualFold(strings.TrimSpace(trusted), sf.PublicKey) {
			res.KeyTrusted, res.TrustedSource = true, source
			break
		}
	}
	return res, nil
}
