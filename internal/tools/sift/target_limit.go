package sift

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
)

// DefaultTargetCap & MaxTargetCap bound the per-target limit on concurrent active scans.
const (
	DefaultTargetCap = 2
	MaxTargetCap     = 16
)

// ErrScanTargetBusy: the user's limit on active scans running against one target at once is reached.
var ErrScanTargetBusy = errors.New("the limit on active scans against this target is reached")

// targetLimits counts the active scans running against each address, across every scanner & every
// sub-agent in this process, so sub-agents scanning at once cannot add up past what the user allows. A nil value is no limit, for a host built without one.
type targetLimits struct {
	mu   sync.Mutex
	busy map[string]int
}

// targetKeys names what a scan occupies: each address it will reach, or the host when none resolved.
func targetKeys(host string, ips []net.IP) []string {
	if len(ips) == 0 {
		return []string{strings.ToLower(host)}
	}
	keys := make([]string, 0, len(ips))
	for _, ip := range ips {
		keys = append(keys, ip.String())
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

// running is the most scans now holding any one of keys.
func (l *targetLimits) running(keys []string) int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	most := 0
	for _, k := range keys {
		most = max(most, l.busy[k])
	}
	return most
}

// acquire takes a slot on every key or on none. The release it returns may be called more than once.
func (l *targetLimits) acquire(keys []string, limit int) (release func(), ok bool) {
	if l == nil {
		return func() {}, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if l.busy[k] >= limit {
			return func() {}, false
		}
	}
	if l.busy == nil {
		l.busy = map[string]int{}
	}
	for _, k := range keys {
		l.busy[k]++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, k := range keys {
				if l.busy[k]--; l.busy[k] <= 0 {
					delete(l.busy, k)
				}
			}
		})
	}, true
}

// TargetCap is how many active scans may run against one target at once: the user's setting
// within 1 to 16, or the default when none is set.
func (s EngagementSettings) TargetCap() int {
	switch {
	case s.MaxPerTarget <= 0:
		return DefaultTargetCap
	case s.MaxPerTarget > MaxTargetCap:
		return MaxTargetCap
	}
	return s.MaxPerTarget
}

// scopeOf reads an endpoint's scope list, which a host built without one leaves nil.
func scopeOf(f func() []string) []string {
	if f == nil {
		return nil
	}
	return f()
}

// clampRate is a scanner's requests-per-second setting held to its default & ceiling.
func clampRate(v, def, ceiling int) int {
	switch {
	case v <= 0:
		return def
	case v > ceiling:
		return ceiling
	}
	return v
}

// CapStatus is the limit as the user sees it, with how to change it.
func (s EngagementSettings) CapStatus() string {
	origin := ""
	if s.MaxPerTarget <= 0 {
		origin = "the default; "
	}
	return fmt.Sprintf("at most %d active scans against one target at once (%schange it with: sift-code engagement set max_per_target N)", s.TargetCap(), origin)
}
