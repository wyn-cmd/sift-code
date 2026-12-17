package agent

import "fmt"

// A fold that frees less than the work needs makes the next request fold again:
// the model reads a file, the fold drops it, and it reads the file again. Three
// installed folds inside a few requests is that loop, not ordinary maintenance.
const (
	foldThrashFolds = 3
	foldThrashSpan  = 12
)

// foldRate counts model requests and the requests automatic folds landed on.
type foldRate struct {
	requests int
	folds    []int
	warned   bool
}

func (r *foldRate) request() { r.requests++ }

// fold records an installed automatic fold and reports whether this is the one
// to warn about. A session is warned once; the warning is advice, not a stop.
func (r *foldRate) fold() bool {
	r.folds = append(r.folds, r.requests)
	if len(r.folds) > foldThrashFolds {
		r.folds = r.folds[len(r.folds)-foldThrashFolds:]
	}
	if r.warned || len(r.folds) < foldThrashFolds || r.folds[len(r.folds)-1]-r.folds[0] > foldThrashSpan {
		return false
	}
	r.warned = true
	return true
}

// reset forgets the history a new conversation or turn must not inherit; the
// warned flag stays, so one session never repeats the advice.
func (r *foldRate) reset() { r.requests, r.folds = 0, nil }

func foldThrashNoticeText(trigger int) string {
	return fmt.Sprintf("Context folded %d times within %d model requests. The compaction point (%d tokens) is close to the fixed prompt plus the files being read, "+
		"so the model may keep re-reading what a fold dropped. Raise [agent].compact_ratio, or use a larger context_window.",
		foldThrashFolds, foldThrashSpan, trigger)
}
