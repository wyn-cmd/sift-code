package control

import (
	"context"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/tool"
)

func askChange(c *Controller) chan paidAnswer {
	done := make(chan paidAnswer, 1)
	go func() {
		allow, err := deviceChangeApprover{c}.ApproveDeviceChange(context.Background(), tool.DeviceChangeRequest{
			Devices: []tool.DeviceTarget{{Name: "r1", Address: "10.30.0.1", Platform: "ios"}}, Mode: "merge", RevertIn: 300,
			Diff: "--- r1 (10.30.0.1, ios)\n+ntp server 10.30.0.50"})
		done <- paidAnswer{allow, err}
	}()
	return done
}

// A device change is put to a person every time: YOLO answers nothing, the card
// carries the device-computed diff, and no answer grants the next change.
func TestDeviceChangeApprovalIsAskedEveryTimeEvenInYolo(t *testing.T) {
	c, requests := paidSearchController(t)
	c.SetToolApprovalMode(ToolApprovalYolo)
	done := askChange(c)
	a := nextApproval(t, requests)
	if a.Tool != DeviceChangeApprovalTool || a.Subject != "r1" || !a.Fresh || a.AllowsSession || a.AllowsPersist {
		t.Fatalf("approval = %+v", a)
	}
	for _, want := range []string{"merge", "r1 (10.30.0.1, ios)", "+ntp server 10.30.0.50", "300 seconds"} {
		if !strings.Contains(a.Reason, want) {
			t.Errorf("the card does not show %q: %q", want, a.Reason)
		}
	}
	select {
	case got := <-done:
		t.Fatalf("YOLO answered a device change: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	c.Approve(a.ID, true, true, true)
	if got := <-done; got.err != nil || !got.allow {
		t.Fatalf("approved = %+v", got)
	}
	again := askChange(c)
	b := nextApproval(t, requests)
	c.Approve(b.ID, false, false, false)
	if got := <-again; got.allow {
		t.Fatal("an earlier approval covered a second change")
	}
}
