package tool

import "context"

type callerKey struct{}

// Caller says which agent a tool call runs for. Depth is 0 for the root agent
// & one more for each sub-agent layer below it.
type Caller struct{ Depth int }

// WithCaller records the calling agent on ctx.
func WithCaller(ctx context.Context, c Caller) context.Context {
	if c.Depth < 0 {
		c.Depth = 0
	}
	return context.WithValue(ctx, callerKey{}, c)
}

// CallerFrom returns the calling agent, & false when ctx was not built by an
// agent's tool loop (a CLI call or a bare test), where nobody can say.
func CallerFrom(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}
