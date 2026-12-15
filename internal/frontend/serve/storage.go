// storage.go — what the runtime keeps on disk, and moving it somewhere else.
package serve

import (
	"sync"
)

// storageMove is a move in flight or the one that just finished. It is polled
// rather than pushed: a move is one operation a person is watching, and the
// panel already refreshes while it runs.
type storageMove struct {
	Root   string `json:"root"`
	To     string `json:"to"`
	Phase  string `json:"phase"`
	Bytes  int64  `json:"bytes"`
	Total  int64  `json:"total"`
	Detail string `json:"detail,omitempty"`
	Err    string `json:"err,omitempty"`
	Done   bool   `json:"done"`
}

// moveTracker holds the one move this server may be running. One at a time is
// not a simplification: two moves could name each other's targets, and the
// journal records a single operation.
type moveTracker struct {
	mu      sync.Mutex
	running bool
	state   storageMove
}
