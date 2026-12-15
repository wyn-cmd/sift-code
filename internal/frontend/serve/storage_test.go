package serve

import (
	"encoding/json"
	"net/http"
	"testing"
)

func readStorage(t *testing.T, base string) map[string]any {
	t.Helper()
	resp, err := http.Get(base + "/storage")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /storage = %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func storageRootsOf(t *testing.T, body map[string]any) map[string]map[string]any {
	t.Helper()
	rows, ok := body["roots"].([]any)
	if !ok {
		t.Fatalf("no roots in %v", body)
	}
	out := map[string]map[string]any{}
	for _, row := range rows {
		entry, ok := row.(map[string]any)
		if !ok {
			t.Fatalf("root row = %T", row)
		}
		out[entry["id"].(string)] = entry
	}
	return out
}

// storagePathLiteral escapes a Windows path for embedding in a JSON string.
func storagePathLiteral(p string) string {
	b, err := json.Marshal(p)
	if err != nil {
		return p
	}
	return string(b[1 : len(b)-1])
}

func getStorage(t *testing.T, url string) map[string]map[string]any {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return storageRootsOf(t, body)
}
