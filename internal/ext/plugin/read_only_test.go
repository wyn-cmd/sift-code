package plugin

import (
	"slices"
	"sync"
	"testing"

	"reasonix/internal/contract/event"
)

type withheldSink struct {
	mu sync.Mutex
	ev []event.Event
}

func (s *withheldSink) Emit(e event.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ev = append(s.ev, e)
}

// The mock lists echo (readOnlyHint) and zed (no hints) so a read_only server registers echo only, live and from cache, and says why zed is missing.
func TestReadOnlyServerRegistersOnlyAnnotatedReadOnlyTools(t *testing.T) {
	redirectCache(t)
	spec := helperSpec()
	spec.ReadOnly = true
	spec.Env["GO_WANT_HELPER_READONLY_ECHO"] = "1"
	host, tools, err := StartAll(t.Context(), []Spec{spec})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name())
	}
	if !slices.Equal(names, []string{"mcp__mock__echo"}) {
		t.Fatalf("live names = %v, want only the readOnlyHint tool", names)
	}
	sink := &withheldSink{}
	host.SetStatusSink(sink)
	host.announceReadOnlyWithheld(host.client(spec.Name))
	if len(sink.ev) != 1 || sink.ev[0].Code != event.NoticeCodeMCPToolsReadOnlyWithheld || sink.ev[0].Detail != "zed" {
		t.Fatalf("withheld notice = %+v", sink.ev)
	}
	host.Close()
	cs, ok := LoadCachedSchemaForSpec(spec)
	if !ok {
		t.Fatal("schema not cached")
	}
	if got := spec.EnabledCachedTools(cs.Tools); len(got) != 1 || got[0].Name != "echo" {
		t.Fatalf("cached tools under read_only = %+v", got)
	}
}

func TestReadOnlyPolicyAdmitsByDeclaredHintsAndBindsIdentity(t *testing.T) {
	open, ro := helperSpec(), helperSpec()
	ro.ReadOnly = true
	for _, c := range []struct {
		readOnly, destructive, want bool
	}{{true, false, true}, {false, false, false}, {true, true, false}, {false, true, false}} {
		if got := ro.AdmitsAnnotations(c.readOnly, c.destructive); got != c.want {
			t.Errorf("read_only admits(readOnly=%v, destructive=%v) = %v", c.readOnly, c.destructive, got)
		}
		if !open.AdmitsAnnotations(c.readOnly, c.destructive) {
			t.Errorf("a server without read_only refused a tool")
		}
	}
	if SchemaCacheKey(open) == SchemaCacheKey(ro) || MCPRuntimeSpecMatches(open, ro) {
		t.Fatal("read_only missing from cache key or runtime identity")
	}
	cached := []CachedTool{{Name: "a", ReadOnly: true}, {Name: "b"}, {Name: "c", ReadOnly: true, Destructive: true}}
	if got := ro.EnabledCachedTools(cached); len(got) != 1 || got[0].Name != "a" {
		t.Fatalf("cached filter = %+v", got)
	}
	if got := open.EnabledCachedTools(cached); len(got) != 3 {
		t.Fatalf("open server filtered cached tools: %+v", got)
	}
}
