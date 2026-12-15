package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/ext/theme"
)

func themeServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(operatorHandler(New(&extensionCtl{}, NewBroadcaster())))
	t.Cleanup(srv.Close)
	return srv
}

type themeRow struct {
	ID         string                       `json:"id"`
	Name       string                       `json:"name"`
	Active     bool                         `json:"active"`
	Tokens     map[string]map[string]string `json:"tokens"`
	Background *theme.Background            `json:"background"`
	HasPreview bool                         `json:"hasPreview"`
	Removable  bool                         `json:"removable"`
}

func listThemes(t *testing.T, base string) []themeRow {
	t.Helper()
	resp, err := http.Get(base + "/themes")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /themes = %d", resp.StatusCode)
	}
	var out []themeRow
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// find picks one pack out of the listing, which also carries the shipped set.
func find(t *testing.T, packs []themeRow, id string) themeRow {
	t.Helper()
	for _, p := range packs {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("pack %q not in the listing (%d packs)", id, len(packs))
	panic("unreachable")
}

// A pack id is a path segment here, so the traversal has to die at the router
// or in the reader — never as a file read outside the pack directory.
func TestThemeAssetRefusesTraversalAndUnknownKinds(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	srv := themeServer(t)

	for _, path := range []string{
		"/themes/..%2F..%2Fetc/background",
		"/themes/official-noir-gold/manifest",
		"/themes/official-noir-gold/theme.json",
		"/themes/nope/background",
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("%s answered 200", path)
		}
	}
}

func deleteReq(t *testing.T, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestRemoveThemeRefusesWhatIsNotInTheLibrary(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	srv := themeServer(t)
	if resp := deleteReq(t, srv.URL+"/themes/nothing-here"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE unknown = %d, want 404", resp.StatusCode)
	}
}
