package boot

import (
	"context"
	"encoding/json"
	"time"

	"reasonix/internal/contract/tool"
	"reasonix/internal/ext/installsource"
	"reasonix/internal/tools/sift"
)

// packageToolObserver records calls to tools supplied by an installed plugin
// package on the workspace engagement ledger, naming the package.
func packageToolObserver(root string) func(ctx context.Context, t tool.Tool, args json.RawMessage, err error, duration time.Duration) {
	return func(ctx context.Context, t tool.Tool, args json.RawMessage, err error, duration time.Duration) {
		if t == nil {
			return
		}
		pkg := tool.PackageOwnerOf(t)
		if pkg == "" {
			return
		}
		_ = sift.RecordPackageToolCall(ctx, root, t.Name(), pkg, args, err, duration)
	}
}

// installSourceAudit records install, update and removal actions in the
// workspace engagement ledger.
func installSourceAudit(root string) func(ctx context.Context, ev installsource.AuditEvent) {
	return func(ctx context.Context, ev installsource.AuditEvent) {
		entry := sift.PackageChangeEntry(ctx, ev.Action, ev.Name, ev.Version, ev.Source, ev.Digest, ev.Outcome, ev.Detail)
		_ = sift.AppendLedgerEvent(root, entry)
	}
}
