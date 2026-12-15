// roles.go — which model takes which job.
package serve

import (
	"context"
	"fmt"
)

// rebuildInPlace reassembles the runtime on the model it is already using, so a
// setting boot only reads while assembling reaches it. Rebuilding refuses
// mid-turn for the same reason a model switch does: the running loop would be
// swapped underneath.
func (s *Server) rebuildInPlace(ctx context.Context) error {
	ref := currentModelRef(s.ctl())
	if ref == "" {
		return fmt.Errorf("no current model to rebuild on")
	}
	return s.switchModel(ctx, ref)
}
