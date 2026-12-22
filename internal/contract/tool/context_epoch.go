package tool

import "context"

type contextEpochKey struct{}

// WithContextEpoch tags ctx with the current projection version so tools that
// deduplicate repeated unchanged reads reset automatically after compaction.
func WithContextEpoch(ctx context.Context, epoch uint64) context.Context {
	return context.WithValue(ctx, contextEpochKey{}, epoch)
}

// ContextEpoch returns the projection version tagged on ctx, or 0 when unset.
func ContextEpoch(ctx context.Context) uint64 {
	if ctx == nil {
		return 0
	}
	epoch, _ := ctx.Value(contextEpochKey{}).(uint64)
	return epoch
}
