// Package traystate folds the event streams of every open pane into the few
// things a status icon can say: something is running, something is waiting for
// you, and this process still holds the workspace with no window on screen. It
// owns no OS handle and draws nothing — a shell that can show an icon reads
// State and paints it, and one that cannot is unaffected by any of this.
package traystate

// Mood is the one thing an icon says at a glance, ranked by what a person has
// to act on: being needed outranks being busy, and busy outranks quiet.
type Mood int

const (
	MoodIdle Mood = iota
	MoodWorking
	MoodAttention
)

// State is what every open pane adds up to.
type State struct {
	Panes     int
	Working   int
	Attention int
	// Jobs counts background jobs still running. A hidden window with a dev
	// server in it is the ghost this has to prevent: nothing else on screen
	// says the process is still doing something on the machine's behalf.
	Jobs int
}
