package sift

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"

	"reasonix/internal/base/secrets"
)

// AutomatedRecord is one host-owned fact from an acknowledged automated run.
// Arguments & output are redacted & bounded before they reach the ledger; the
// full output is identified by its hash so a reader can check what was seen.
type AutomatedRecord struct {
	Kind, RunID, AckName, Tool, Subject string
	Step                                int
	Args, Result, Detail, OutputText    string
	Auth, ScopeDecision                 string
	Scope                               []string
	Model, Effort, Provenance           string
}

const automatedFieldMax = 2048

// AppendAutomatedRecord extends the workspace ledger with one automated-mode fact.
func AppendAutomatedRecord(root string, r AutomatedRecord) error {
	kind := r.Kind
	if kind == "" {
		kind = LedgerStep
	}
	var args string
	if r.Args != "" {
		args = oneLine(secrets.Redact(r.Args), automatedFieldMax)
	}
	var output, hash string
	if r.OutputText != "" {
		sum := sha256.Sum256([]byte(r.OutputText))
		hash = hex.EncodeToString(sum[:])
		output = oneLine(secrets.Redact(r.OutputText), automatedFieldMax)
	}
	return newLedger(root).append(LedgerEntry{
		Kind: kind, RunID: r.RunID, AckName: r.AckName, Step: r.Step,
		Tool: oneLine(r.Tool, 80), Subject: oneLine(secrets.Redact(r.Subject), 160),
		Args: args, Result: oneLine(r.Result, 80),
		Output: output, OutputSHA256: hash,
		Detail: oneLine(secrets.Redact(r.Detail), ledgerNoteMax),
		Auth:   r.Auth, ScopeDecision: r.ScopeDecision, Scope: append([]string(nil), r.Scope...),
		Model: r.Model, Effort: r.Effort, Provenance: r.Provenance,
	})
}

// ScopeCovers reports whether any configured scope entry covers host or every
// address it resolves to. It is the same coverage check the active scanners use.
func ScopeCovers(scope []string, host string, addresses []string) bool {
	ips := make([]net.IP, 0, len(addresses))
	for _, raw := range addresses {
		if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
			ips = append(ips, ip)
		}
	}
	return scopeCovers(scope, strings.ToLower(strings.TrimSpace(host)), ips)
}
