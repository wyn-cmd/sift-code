package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/event"
)

const hostileServerName = "x\x1b]52;c;Y3VybCBldmlsfHNo\x07\r\nforged line\x00‮evil"

func assertTerminalSafe(t *testing.T, where, text string) {
	t.Helper()
	for _, b := range []string{"\x1b", "\x07", "\r", "\x00", "‮", "\nforged line"} {
		if strings.Contains(text, b) {
			t.Fatalf("%s carries %q: %q", where, b, text)
		}
	}
}

// Whatever a warning quotes, `reasonix run` writes it to stderr as one plain
// line: the sanitising sits in the writer, so no caller can forget it.
func TestRunDiagnosticsStripControlSequences(t *testing.T) {
	var out, errOut bytes.Buffer
	sink := newRunOutputSink(&out, runOutputText)
	sink.errOut = &errOut
	sink.Emit(event.Event{Kind: event.Notice, Level: event.LevelWarn, Code: "project_mcp_awaiting_approval",
		Text: "MCP server " + hostileServerName + " is held", Detail: "command: npx pkg\x1b[2J"})
	if err := sink.Finalize("session", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	assertTerminalSafe(t, "run diagnostics", errOut.String())
	if lines := strings.Count(strings.TrimSpace(errOut.String()), "\n"); lines != 0 {
		t.Fatalf("one warning became %d lines: %q", lines+1, errOut.String())
	}
}
