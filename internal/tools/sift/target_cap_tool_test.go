package sift

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A scan holds its slot for as long as it runs & gives it back when it ends, through a real
// scanner: with a limit of one, a second probe of a target mid-probe is refused with the cause.
func TestScannerHoldsItsTargetSlotWhileItRuns(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	eng := EngagementEndpoint{Settings: func() EngagementSettings { return EngagementSettings{SelfOwned: true, MaxPerTarget: 1} }}
	pt := newNetProbeTool(scannerHost{root: workspace(t), eng: eng, limits: &targetLimits{}}, NetProbeEndpoint{RateLimit: 100, Scope: func() []string { return []string{"127.0.0.1"} }})
	pt.resolve = func(context.Context, string) ([]net.IP, error) { return loopback, nil }
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	args := json.RawMessage(`{"check":"tls","target":"127.0.0.1","port":` + port + `,"timeout_sec":5}`)

	holdOne := func() (context.CancelFunc, <-chan error) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { _, err := pt.Execute(ctx, args); done <- err }()
		select {
		case c := <-accepted:
			t.Cleanup(func() { c.Close() })
		case err := <-done:
			t.Fatalf("the probe ended before reaching the target: %v", err)
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatal("the probe never reached the target")
		}
		return cancel, done
	}
	cancel, done := holdOne()
	_, err = pt.Execute(context.Background(), args)
	if !errors.Is(err, ErrScanTargetBusy) || !strings.Contains(err.Error(), "max_per_target") {
		t.Fatalf("the second probe returned %v, want a busy refusal that says how to change the limit", err)
	}
	cancel()
	<-done
	cancel, done = holdOne() // the slot came back when the first probe ended
	cancel()
	<-done
}
