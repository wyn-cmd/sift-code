package sift

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"reasonix/internal/contract/tool"
)

func ips(s ...string) []net.IP {
	out := make([]net.IP, len(s))
	for i, v := range s {
		out[i] = net.ParseIP(v)
	}
	return out
}

func TestTargetLimitsHoldAndFreeSlots(t *testing.T) {
	l := &targetLimits{}
	k := targetKeys("a.example.com", ips("10.0.0.5"))
	r1, ok1 := l.acquire(k, 2)
	_, ok2 := l.acquire(k, 2)
	if !ok1 || !ok2 {
		t.Fatal("two slots under a limit of two were refused")
	}
	if _, ok := l.acquire(k, 2); ok {
		t.Fatal("a third slot was granted under a limit of two")
	}
	r1()
	r1() // a second release must not free a second slot
	if got := l.running(k); got != 1 {
		t.Fatalf("running = %d after one release called twice, want 1", got)
	}
	if _, ok := l.acquire(k, 2); !ok {
		t.Fatal("a freed slot was not reusable")
	}
}

// A scan occupies each address it reaches, so another name for the same machine, or a scan
// whose address list overlaps, shares the count; a wholly different address does not.
func TestTargetLimitsCountAddressesNotNames(t *testing.T) {
	l := &targetLimits{}
	if _, ok := l.acquire(targetKeys("one.example.com", ips("10.0.0.5", "10.0.0.6")), 1); !ok {
		t.Fatal("first scan refused")
	}
	if _, ok := l.acquire(targetKeys("alias.example.com", ips("10.0.0.5")), 1); ok {
		t.Fatal("another name for the same address got its own slot")
	}
	if _, ok := l.acquire(targetKeys("overlap.example.com", ips("10.0.0.6", "10.0.0.7")), 1); ok {
		t.Fatal("an overlapping address list got a slot")
	}
	if got := l.running(targetKeys("x", ips("10.0.0.7"))); got != 0 {
		t.Fatalf("a refused scan left a slot on 10.0.0.7: %d", got)
	}
	if _, ok := l.acquire(targetKeys("other.example.com", ips("10.0.0.9")), 1); !ok {
		t.Fatal("an unrelated address was refused")
	}
}

func TestTargetLimitsWithoutOneAreNoLimit(t *testing.T) {
	var l *targetLimits
	for range 50 {
		if _, ok := l.acquire(targetKeys("a", nil), 1); !ok {
			t.Fatal("a nil limiter refused a scan")
		}
	}
}

func TestTargetCapIsClampedAndDefaults(t *testing.T) {
	for in, want := range map[int]int{0: 2, -3: 2, 1: 1, 5: 5, 16: 16, 17: 16, 1000: 16} {
		if got := (EngagementSettings{MaxPerTarget: in}).TargetCap(); got != want {
			t.Errorf("MaxPerTarget %d gave a cap of %d, want %d", in, got, want)
		}
	}
	if s := (EngagementSettings{}).CapStatus(); !strings.Contains(s, "at most 2") || !strings.Contains(s, "the default") || !strings.Contains(s, "max_per_target") {
		t.Errorf("default status = %q", s)
	}
	if s := (EngagementSettings{MaxPerTarget: 4}).CapStatus(); !strings.Contains(s, "at most 4") || strings.Contains(s, "the default") {
		t.Errorf("set status = %q", s)
	}
}

func capAuth(root string, max int, l *targetLimits) scanAuth {
	a := authFor(root, EngagementSettings{Name: "Acme", Reference: "SOW-1", AuthorisedBy: "A. Client", MaxPerTarget: max}, time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	a.h.limits = l
	return a
}

func TestAuthoriseScanRefusesPastTheCapAndRecordsWhy(t *testing.T) {
	root, l, target := workspace(t), &targetLimits{}, ips("10.20.0.5")
	scope := []string{"10.20.0.0/24"}
	r1, err := authoriseScan(context.Background(), capAuth(root, 1, l), scope, 20, "app.example.com", target, "web")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := authoriseScan(context.Background(), capAuth(root, 1, l), scope, 20, "app.example.com", target, "web")
	if !errors.Is(err, ErrScanTargetBusy) || !strings.Contains(err.Error(), "max_per_target") || !strings.Contains(err.Error(), "app.example.com") {
		t.Fatalf("the second scan returned %v, want a busy refusal that says how to change the limit", err)
	}
	r2() // never nil
	if e := lastAuth(t, root); e.Auth != authTargetBusy || e.Outcome != "refused" || e.Detail != "1 of 1 allowed" {
		t.Fatalf("recorded %+v", e)
	}
	r1()
	r3, err := authoriseScan(context.Background(), capAuth(root, 1, l), scope, 20, "app.example.com", target, "web")
	if err != nil {
		t.Fatalf("a freed slot was refused: %v", err)
	}
	r3()
}

// A person is not asked to approve a scan that cannot start.
func TestAuthoriseScanChecksTheCapBeforeAskingAnyone(t *testing.T) {
	root, l, target := workspace(t), &targetLimits{}, ips("192.0.2.9")
	approver := &fixedApprover{allow: true}
	ctx := tool.WithActiveScanApprover(context.Background(), approver)
	r1, err := authoriseScan(ctx, capAuth(root, 1, l), nil, 20, "out.example.com", target, "web")
	if err != nil || approver.asked != 1 {
		t.Fatalf("first scan: %v, asked %d", err, approver.asked)
	}
	if _, err := authoriseScan(ctx, capAuth(root, 1, l), nil, 20, "out.example.com", target, "web"); !errors.Is(err, ErrScanTargetBusy) {
		t.Fatalf("second scan returned %v", err)
	}
	if approver.asked != 1 {
		t.Fatalf("the user was asked %d times, want once", approver.asked)
	}
	r1()
}

func TestAuthoriseScanNeverHoldsMoreThanTheCapAtOnce(t *testing.T) {
	root, l := workspace(t), &targetLimits{}
	var held, peak, refused atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			release, err := authoriseScan(context.Background(), capAuth(root, 3, l), []string{"10.20.0.0/24"}, 20, "app.example.com", ips("10.20.0.5"), "web")
			if err != nil {
				refused.Add(1)
				return
			}
			n := held.Add(1)
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			time.Sleep(20 * time.Millisecond)
			held.Add(-1)
			release()
		})
	}
	wg.Wait()
	if peak.Load() > 3 {
		t.Fatalf("%d scans held a slot at once, the cap is 3", peak.Load())
	}
	if refused.Load() == 0 {
		t.Fatal("twelve at once under a cap of three, and none was refused")
	}
}
