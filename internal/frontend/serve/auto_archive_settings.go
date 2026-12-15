package serve

import (
	"sync/atomic"
)

// pinsSynced records that some window has told this process which
// conversations the user pinned; until then nothing is archived automatically,
// because the kernel cannot tell what the user wanted kept.
var pinsSynced atomic.Bool

// sweepInactiveSessions is the only caller of the controller's sweep.
func (s *Server) sweepInactiveSessions() int {
	if !pinsSynced.Load() {
		return 0
	}
	n := s.ctl().ArchiveInactiveSessions()
	if n > 0 {
		s.bc.treeChanged()
	}
	return n
}
