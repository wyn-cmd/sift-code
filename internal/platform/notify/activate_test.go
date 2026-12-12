package notify

import "testing"

// Windows grants the right to take the foreground to the process a click
// activates; a click hands it on.
func TestAClickHandsOnTheForegroundRight(t *testing.T) {
	var granted int
	prev := allowForeground
	allowForeground = func() { granted++ }
	t.Cleanup(func() { allowForeground = prev })
	activated()
	if granted != 1 {
		t.Fatalf("granted %d times for one click", granted)
	}
}
