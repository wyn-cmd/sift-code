package control

import (
	"maps"
	"sort"
	"strings"
	"sync"

	"reasonix/internal/contract/event"
	"reasonix/internal/contract/pricing"
	"reasonix/internal/state/usagereport"
)

// UsageSourceSummary is one usage source's share of a session.
type UsageSourceSummary struct {
	Source           string            `json:"source"`
	Requests         int               `json:"requests"`
	PromptTokens     int               `json:"promptTokens"`
	CompletionTokens int               `json:"completionTokens"`
	ReasoningTokens  int               `json:"reasoningTokens"`
	CacheHitTokens   int               `json:"cacheHitTokens"`
	CacheMissTokens  int               `json:"cacheMissTokens"`
	Cost             pricing.CostQuote `json:"cost"`
}

// UsageSummary is the session's billed token and cost breakdown.
type UsageSummary struct {
	Requests         int                  `json:"requests"`
	PromptTokens     int                  `json:"promptTokens"`
	CompletionTokens int                  `json:"completionTokens"`
	ReasoningTokens  int                  `json:"reasoningTokens"`
	CacheHitTokens   int                  `json:"cacheHitTokens"`
	CacheMissTokens  int                  `json:"cacheMissTokens"`
	Estimated        bool                 `json:"estimated"`
	Cost             pricing.CostQuote    `json:"cost"`
	Sources          []UsageSourceSummary `json:"sources"`
}

type usageSourceDetail struct {
	requests         int
	promptTokens     int
	completionTokens int
	reasoningTokens  int
	cacheHitTokens   int
	cacheMissTokens  int
	quotes           []pricing.CostQuote
}

// usageTally accumulates the session's billed tokens off the event stream. It
// is a strict leaf: it never calls back into the Controller, and it does not
// own where the record goes — the session's own persistence point supplies the
// path, so the two can never disagree about which session was being written.
type usageTally struct {
	mu      sync.Mutex
	usage   usagereport.Usage
	details map[string]*usageSourceDetail
	quotes  []pricing.CostQuote
	writes  func(string, usagereport.Report) error
}

func newUsageTally() *usageTally {
	return &usageTally{details: map[string]*usageSourceDetail{}, writes: usagereport.Save}
}

// observe folds one usage event in. The caller has already established that
// this is a billable Usage event.
func (t *usageTally) observe(e event.Event) {
	if t == nil || e.Usage == nil {
		return
	}
	u := e.Usage
	source := usageSourceKey(e.UsageSource)

	t.mu.Lock()
	defer t.mu.Unlock()
	t.usage.PromptTokens += u.PromptTokens
	t.usage.CompletionTokens += u.CompletionTokens
	t.usage.ReasoningTokens += u.ReasoningTokens
	t.usage.CacheHitTokens += u.CacheHitTokens
	t.usage.CacheMissTokens += u.CacheMissTokens
	t.usage.RequestCount++
	t.usage.Estimated = t.usage.Estimated || u.Estimated
	if t.usage.Sources == nil {
		t.usage.Sources = map[string]usagereport.Source{}
	}
	entry := t.usage.Sources[source]
	entry.RequestCount++
	t.usage.Sources[source] = entry
	if t.usage.ColdStart == nil && source == event.UsageSourceExecutor {
		t.usage.ColdStart = &usagereport.ColdStart{
			PromptTokens:    u.PromptTokens,
			CacheHitTokens:  u.CacheHitTokens,
			CacheMissTokens: u.CacheMissTokens,
		}
	}
	if t.details == nil {
		t.details = map[string]*usageSourceDetail{}
	}
	d := t.details[source]
	if d == nil {
		d = &usageSourceDetail{}
		t.details[source] = d
	}
	d.requests++
	d.promptTokens += u.PromptTokens
	d.completionTokens += u.CompletionTokens
	d.reasoningTokens += u.ReasoningTokens
	d.cacheHitTokens += u.CacheHitTokens
	d.cacheMissTokens += u.CacheMissTokens
	if e.CostQuote != nil {
		q := *e.CostQuote
		d.quotes = append(d.quotes, q)
		t.quotes = append(t.quotes, q)
	}
}

func (t *usageTally) summary(display string) UsageSummary {
	if t == nil {
		return UsageSummary{Sources: []UsageSourceSummary{}, Cost: pricing.AggregateQuotes(nil, display)}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := UsageSummary{
		Requests: t.usage.RequestCount, PromptTokens: t.usage.PromptTokens,
		CompletionTokens: t.usage.CompletionTokens, ReasoningTokens: t.usage.ReasoningTokens,
		CacheHitTokens: t.usage.CacheHitTokens, CacheMissTokens: t.usage.CacheMissTokens,
		Estimated: t.usage.Estimated, Cost: pricing.AggregateQuotes(append([]pricing.CostQuote(nil), t.quotes...), display),
		Sources: make([]UsageSourceSummary, 0, len(t.details)),
	}
	for name, d := range t.details {
		out.Sources = append(out.Sources, UsageSourceSummary{
			Source: name, Requests: d.requests, PromptTokens: d.promptTokens,
			CompletionTokens: d.completionTokens, ReasoningTokens: d.reasoningTokens,
			CacheHitTokens: d.cacheHitTokens, CacheMissTokens: d.cacheMissTokens,
			Cost: pricing.AggregateQuotes(append([]pricing.CostQuote(nil), d.quotes...), display),
		})
	}
	sort.Slice(out.Sources, func(i, j int) bool {
		ti := out.Sources[i].PromptTokens + out.Sources[i].CompletionTokens
		tj := out.Sources[j].PromptTokens + out.Sources[j].CompletionTokens
		if ti != tj {
			return ti > tj
		}
		return out.Sources[i].Source < out.Sources[j].Source
	})
	return out
}

// writeTo persists the record beside the session at path. A session with no
// path and one that billed nothing both write nothing rather than a record
// saying zero, which a reader cannot tell from a session that made no calls.
func (t *usageTally) writeTo(path string) error {
	if t == nil || path == "" {
		return nil
	}
	t.mu.Lock()
	if t.usage.RequestCount == 0 {
		t.mu.Unlock()
		return nil
	}
	report := usagereport.Report{Version: usagereport.Version, Usage: t.snapshotLocked()}
	write := t.writes
	t.mu.Unlock()
	return write(path, report)
}

// snapshotLocked copies the accounting so the marshal cannot race the next
// event. Callers hold mu.
func (t *usageTally) snapshotLocked() usagereport.Usage {
	out := t.usage
	out.Sources = maps.Clone(t.usage.Sources)
	if t.usage.ColdStart != nil {
		cold := *t.usage.ColdStart
		out.ColdStart = &cold
	}
	return out
}

// usageSourceKey names the origin a usage event is billed to. An empty source
// means the executor: the field postdates it, and every reader that splits by
// source has always resolved it that way.
func usageSourceKey(source string) string {
	if s := strings.TrimSpace(source); s != "" {
		return s
	}
	return event.UsageSourceExecutor
}
