package tool

import (
	"context"
	"encoding/json"
	"time"
)

// ApprovalPreview is the structured facts a tool wants shown on its approval
// card. Rows are labelled facts a person reads before allowing the call;
// HighRisk lists every action that installs or runs code in full.
type ApprovalPreview struct {
	Title    string               `json:"title,omitempty"`
	Rows     []ApprovalPreviewRow `json:"rows,omitempty"`
	HighRisk []string             `json:"highRisk,omitempty"`
}

// ApprovalPreviewRow is one labelled fact on an approval card.
type ApprovalPreviewRow struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// ApprovalPreviewer is implemented by a tool that can describe what an
// approval would do, from the exact arguments the person is deciding on.
type ApprovalPreviewer interface {
	ApprovalPreview(args json.RawMessage) *ApprovalPreview
}

// ApprovalPreviewOf returns t's preview for args, or nil when it has none.
func ApprovalPreviewOf(t Tool, args json.RawMessage) *ApprovalPreview {
	if p, ok := t.(ApprovalPreviewer); ok {
		return p.ApprovalPreview(args)
	}
	return nil
}

// PackageOwnerOf names the installed plugin package that supplied t, or "".
func PackageOwnerOf(t Tool) string {
	if m, ok := t.(MCPPackageMetadata); ok {
		if owner := m.MCPPackageName(); owner != "" {
			return owner
		}
	}
	if e, ok := t.(interface{ ExtensionPackageName() string }); ok {
		return e.ExtensionPackageName()
	}
	return ""
}

// ToolCallObserverFunc receives each finished tool call with the tool it ran
// against, so the host can attribute calls to the package that supplied them.
type ToolCallObserverFunc func(ctx context.Context, t Tool, args json.RawMessage, err error, duration time.Duration)

type observerKey struct{}

// WithToolCallObserver attaches the host's tool-call observer to ctx.
func WithToolCallObserver(ctx context.Context, f ToolCallObserverFunc) context.Context {
	if f == nil {
		return ctx
	}
	return context.WithValue(ctx, observerKey{}, f)
}

// ObserveToolCall reports a finished tool call to the observer on ctx.
func ObserveToolCall(ctx context.Context, t Tool, args json.RawMessage, err error, duration time.Duration) {
	if f, ok := ctx.Value(observerKey{}).(ToolCallObserverFunc); ok && f != nil && t != nil {
		f(ctx, t, args, err, duration)
	}
}
