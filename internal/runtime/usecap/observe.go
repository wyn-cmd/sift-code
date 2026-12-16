package usecap

import (
	"context"
	"encoding/json"
	"time"

	"reasonix/internal/contract/tool"
)

// executeObserved runs one target tool and reports the finished call to the
// host observer on ctx, so a package-supplied target is attributed to its owner.
func executeObserved(ctx context.Context, target tool.Tool, args json.RawMessage) (string, error) {
	started := time.Now()
	out, err := target.Execute(ctx, args)
	tool.ObserveToolCall(ctx, target, args, err, time.Since(started))
	return out, err
}
