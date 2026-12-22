package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"

	"reasonix/internal/contract/provider"
)

// requestEffortState is the reasoning depth every main-loop request carries when
// the session changed it after the provider was built; empty means the effort the
// provider was built with.
type requestEffortState struct{ level atomic.Pointer[string] }

func (s *requestEffortState) set(level string) {
	if level == "" {
		s.level.Store(nil)
		return
	}
	s.level.Store(&level)
}

func (s *requestEffortState) get() string {
	if p := s.level.Load(); p != nil {
		return *p
	}
	return ""
}

// RequestEffortLevels are the depths this session's provider takes per request;
// empty when it takes only the effort it was built with.
func (a *Agent) RequestEffortLevels() []string {
	if p, ok := a.svc.prov.(provider.RequestEffortProvider); ok {
		return p.RequestEfforts()
	}
	return nil
}

// SetRequestEffort makes later main requests carry level; "" returns to the
// provider's built effort. It rides the request, never the prompt, so the cached
// prefix is unchanged. The caller checked the level against RequestEffortLevels.
func (a *Agent) SetRequestEffort(level string) {
	a.sess.effort.set(strings.ToLower(strings.TrimSpace(level)))
}

// RequestEffort is the depth the next main request carries over the built one,
// "" when none.
func (a *Agent) RequestEffort() string { return a.sess.effort.get() }

type requestEffortKey struct{}

// WithRequestEffort carries the session's switched depth into a tool call, so a
// sub-agent that inherits its parent's effort inherits the one in force now and
// not the one the parent's provider was built with.
func WithRequestEffort(ctx context.Context, level string) context.Context {
	if level == "" {
		return ctx
	}
	return context.WithValue(ctx, requestEffortKey{}, level)
}

// mechanicalLowEffortEligible reports whether this round follows a purely
// mechanical discovery/bookkeeping tool batch on a DeepSeek endpoint that
// accepts "low" effort. Coding, editing, shell, security scanner, and error
// rounds always keep the provider's full configured effort.
func (a *Agent) mechanicalLowEffortEligible(msgs []provider.Message) bool {
	if a == nil || !sharedWindowInputPolicyOf(a.svc.prov).DiscardsPriorTurnReasoning {
		return false
	}
	if !slices.Contains(a.RequestEffortLevels(), "low") {
		return false
	}
	// Walk backwards over trailing tool results (skipping derived host notes)
	// to find the immediately preceding assistant tool-call message.
	i := len(msgs) - 1
	for i >= 0 && msgs[i].Derived {
		i--
	}
	toolCount := 0
	for i >= 0 && msgs[i].Role == provider.RoleTool {
		if looksLikeToolError(msgs[i].Content) {
			return false
		}
		toolCount++
		i--
	}
	if toolCount == 0 || i < 0 || msgs[i].Role != provider.RoleAssistant || len(msgs[i].ToolCalls) == 0 {
		return false
	}
	for _, tc := range msgs[i].ToolCalls {
		if !isMechanicalToolCall(tc) {
			return false
		}
	}
	return true
}

func isMechanicalToolCall(tc provider.ToolCall) bool {
	switch tc.Name {
	case "todo_write", "engagement_log", "glob", "ls":
		return true
	case "use_capability":
		var args struct {
			Action string `json:"action"`
		}
		if json.Unmarshal([]byte(tc.Arguments), &args) != nil {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(args.Action)) {
		case "list", "describe", "search":
			return true
		}
	}
	return false
}

func looksLikeToolError(body string) bool {
	lower := strings.ToLower(strings.TrimSpace(body))
	return strings.HasPrefix(lower, "error:") ||
		strings.HasPrefix(lower, "failed:") ||
		strings.Contains(lower, "\nerror:")
}
