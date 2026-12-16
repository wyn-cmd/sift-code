package sift

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// LedgerPackage records an installed plugin package's lifecycle: install,
// update, or removal, and the tools it supplied.
const LedgerPackage = "package"

// AppendLedgerEvent appends one host record to the workspace's ledger.
func AppendLedgerEvent(root string, e LedgerEntry) error {
	return newLedger(root).append(e)
}

// RecordPackageToolCall records a tool call made on behalf of an installed
// plugin package, naming the package that supplied the tool.
func RecordPackageToolCall(ctx context.Context, root, toolName, pkg string, args json.RawMessage, callErr error, duration time.Duration) error {
	if strings.TrimSpace(pkg) == "" {
		return nil
	}
	sum := sha256.Sum256(args)
	e := LedgerEntry{Kind: LedgerTool, Tool: toolName, Package: pkg, Subject: ledgerSubject(args), ArgsSHA256: hex.EncodeToString(sum[:]),
		Outcome: "ok", DurationMS: duration.Milliseconds(), Agent: callerLabel(ctx)}
	if callErr != nil {
		e.Outcome, e.Detail = "error", oneLine(callErr.Error(), 300)
	}
	return newLedger(root).append(e)
}

// PackageChangeEntry is the ledger record for one package install, update or
// removal action.
func PackageChangeEntry(ctx context.Context, action, name, version, source, digest, outcome, detail string) LedgerEntry {
	subject := name
	if version != "" {
		subject = name + "@" + version
	}
	return LedgerEntry{Kind: LedgerPackage, Tool: action, Subject: subject, Package: name,
		Outcome: outcome, Detail: packageChangeDetail(source, digest, detail), Agent: callerLabel(ctx)}
}

func packageChangeDetail(source, digest, detail string) string {
	var parts []string
	if s := strings.TrimSpace(source); s != "" {
		parts = append(parts, "source="+oneLine(s, 160))
	}
	if d := strings.TrimSpace(digest); d != "" {
		parts = append(parts, "digest="+d)
	}
	if e := strings.TrimSpace(detail); e != "" {
		parts = append(parts, oneLine(e, 200))
	}
	return strings.Join(parts, " ")
}
