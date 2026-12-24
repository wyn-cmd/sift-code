package agent

import (
	"context"
	"fmt"
	"slices"

	"reasonix/internal/contract/agentcomposition"
	"reasonix/internal/contract/provider"
	"reasonix/internal/contract/tool"
	"reasonix/internal/runtime/persona"
	"reasonix/internal/state/sessionstore"
)

type compositionContextKey struct{}

func (a *Agent) compositionContext(ctx context.Context) context.Context {
	return WithComposition(ctx, a.Session().Composition())
}

// WithComposition binds b for a child started outside a parent's turn, so it gets
// the same tools, limits and persona as one the parent delegates to.
func WithComposition(ctx context.Context, b *agentcomposition.Binding) context.Context {
	if b == nil {
		return ctx
	}
	return context.WithValue(ctx, compositionContextKey{}, b)
}

// CompositionChildTools is what a sub-agent starts with under a composition that names its own
// tools: those tools & no more, since restrictChildComposition still bounds the child. It is nil
// when the composition inherits the session's tools.
func CompositionChildTools(ctx context.Context) []string {
	b, _ := ctx.Value(compositionContextKey{}).(*agentcomposition.Binding)
	if !b.SelectsTools() {
		return nil
	}
	ids := make([]string, 0, len(b.Resolved.Tools.Members))
	for _, m := range b.Resolved.Tools.Members {
		ids = append(ids, m.ID)
	}
	return ids
}

func restrictChildComposition(ctx context.Context, reg *tool.Registry) {
	b, _ := ctx.Value(compositionContextKey{}).(*agentcomposition.Binding)
	if b == nil || reg == nil {
		return
	}
	profile := reg.AllNames()
	selected := func(s agentcomposition.Selection, id string) bool {
		return s.Mode == agentcomposition.Inherit || slices.ContainsFunc(s.Members, func(m agentcomposition.Module) bool { return m.ID == id })
	}
	reg.Restrict(func(t tool.Tool) bool {
		if !slices.Contains(profile, t.Name()) {
			return false
		}
		if m, ok := t.(tool.MCPMetadata); ok {
			return selected(b.Resolved.MCP, m.MCPServerName())
		}
		if e, ok := t.(interface{ ExtensionPackageName() string }); ok {
			return selected(b.Resolved.Extensions, e.ExtensionPackageName())
		}
		return tool.ReachOf(t) == tool.ReachHostControl || selected(b.Resolved.Tools, t.Name())
	})
}

func ChildCompositionPrompt(ctx context.Context, base string) string {
	b, _ := ctx.Value(compositionContextKey{}).(*agentcomposition.Binding)
	if b == nil {
		return base
	}
	p := b.Resolved.Persona
	settings := persona.Settings{Prefix: p.Prefix, Suffix: p.Suffix, IncludeRuntimeContext: p.IncludeRuntimeContext}
	return persona.ApplySuffix(persona.ApplyPrefix(base, settings), settings)
}

// BindChildComposition is called before the first child provider request.
func BindChildComposition(ctx context.Context, sess *sessionstore.Session, decorate bool) error {
	b, _ := ctx.Value(compositionContextKey{}).(*agentcomposition.Binding)
	if b == nil {
		return nil
	}
	if old := sess.Composition(); old != nil {
		if old.Digest != b.Digest {
			return fmt.Errorf("%w: child composition differs from parent", agentcomposition.ErrUnavailable)
		}
		return nil
	}
	if decorate {
		messages := sess.Snapshot()
		for i := range messages {
			if messages[i].Role == provider.RoleSystem {
				messages[i].Content = ChildCompositionPrompt(ctx, messages[i].Content)
				break
			}
		}
		sess.Replace(messages)
	}
	sess.BindComposition(b)
	return nil
}
