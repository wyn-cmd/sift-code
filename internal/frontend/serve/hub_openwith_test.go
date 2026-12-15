package serve

import (
	"encoding/json"
	"testing"

	"reasonix/internal/platform/openwith"
)

type openCall struct {
	id, dir   string
	forbidden []string
}

func stubOpenWith(t *testing.T, err error) *[]openCall {
	t.Helper()
	var calls []openCall
	list, open := openWithList, openWithOpen
	openWithList = func(forbidden []string) []openwith.Status {
		return []openwith.Status{{ID: "vscode", Name: "Visual Studio Code", Available: true}, {ID: "cursor", Name: "Cursor"}}
	}
	openWithOpen = func(id, dir string, forbidden []string) (string, error) {
		calls = append(calls, openCall{id, dir, forbidden})
		return "Visual Studio Code", err
	}
	t.Cleanup(func() { openWithList, openWithOpen = list, open })
	return &calls
}

func jsonString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}
