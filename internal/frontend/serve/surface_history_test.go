package serve

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/event"
	"reasonix/internal/state/store"
)

type surfaceCtl struct {
	extensionCtl
	path     string
	surfaces []event.ExtensionSurfacePayload
}

func (c *surfaceCtl) SessionPath() string                                { return c.path }
func (c *surfaceCtl) ExtensionSurfaces() []event.ExtensionSurfacePayload { return c.surfaces }

func TestSurfaceMarkerNeverRecordsPluginContent(t *testing.T) {
	path := filepath.Join(testenv.TempDir(t), "session.jsonl")
	var log wireLog
	log.write(path, []byte(`{"kind":"extension_surface","extension":{"pluginId":"alpha","surfaceId":"form","kind":"form","form":{"message":"PRIVATE","fields":[{"key":"secret","kind":"input","default":"SECRET"}]}}}`))
	log.write(path, []byte(`{"kind":"extension_surface","extension":{"pluginId":"alpha","surfaceId":"toast","kind":"notification","notification":{"title":"DO NOT REPLAY"}}}`))
	data, err := os.ReadFile(store.SessionWireLog(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"PRIVATE", "SECRET", "default", "DO NOT REPLAY", "toast"} {
		if strings.Contains(string(data), private) {
			t.Fatalf("recorded content: %s", data)
		}
	}
	if !strings.Contains(string(data), event.SurfaceExpired) {
		t.Fatalf("no expiry identity: %s", data)
	}
}

// fillTo grows a session's log past the cap with frames the log keeps (a turn
// per frame), so the next frame it is offered is refused and witnessed.
func fillTo(t *testing.T, log *wireLog, path string) {
	t.Helper()
	filler := []byte(`{"kind":"notice","text":"` + strings.Repeat("x", 4096) + `"}`)
	for range wireLogMaxBytes/len(filler) + 2 {
		log.write(path, filler)
	}
}
