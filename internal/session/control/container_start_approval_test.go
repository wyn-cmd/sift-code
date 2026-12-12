package control

import (
	"context"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/tool"
)

// Starting a container runs third-party code on the user's runtime, so YOLO answers nothing, the card shows what would run and where it listens, and no grant outlives the one start.
func TestContainerStartApprovalWaitsForAPersonEvenInYolo(t *testing.T) {
	c, requests := paidSearchController(t)
	c.SetAutoApproveTools(true)
	req := tool.ContainerStartRequest{Runtime: "podman", Image: "batfish/batfish 2026.08.27.3685", Name: "sift-code-batfish",
		Address: "127.0.0.1:9996", Memory: "8g", Purpose: "no host folder is mounted"}
	ask := func() chan paidAnswer {
		done := make(chan paidAnswer, 1)
		go func() {
			allow, err := containerStartApprover{c}.ApproveContainerStart(context.Background(), req)
			done <- paidAnswer{allow, err}
		}()
		return done
	}

	done := ask()
	approval := nextApproval(t, requests)
	if approval.Tool != ContainerStartApprovalTool || approval.Subject != "sift-code-batfish" || !approval.Fresh {
		t.Fatalf("approval = %+v", approval)
	}
	for _, want := range []string{"podman", "batfish/batfish 2026.08.27.3685", "127.0.0.1:9996", "8g", "no host folder is mounted"} {
		if !strings.Contains(approval.Reason, want) {
			t.Fatalf("the card does not show %q: %q", want, approval.Reason)
		}
	}
	if approval.AllowsSession || approval.AllowsPersist {
		t.Fatalf("session=%v persist=%v, want neither offered", approval.AllowsSession, approval.AllowsPersist)
	}
	select {
	case got := <-done:
		t.Fatalf("auto-approval started a container: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	c.Approve(approval.ID, true, true, false)
	if got := <-done; got.err != nil || !got.allow {
		t.Fatalf("approved = %+v", got)
	}

	done = ask()
	again := nextApproval(t, requests)
	c.Approve(again.ID, false, false, false)
	if got := <-done; got.err != nil || got.allow {
		t.Fatalf("a session answer outlived its start, or a refusal allowed: %+v", got)
	}
}
