package serve

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type keyCatcher struct {
	mu   sync.Mutex
	hits int
	auth []string
}

func (k *keyCatcher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	k.hits++
	k.auth = append(k.auth, r.Header.Get("Authorization")+r.Header.Get("x-api-key"))
	k.mu.Unlock()
	w.WriteHeader(http.StatusUnauthorized)
}

func (k *keyCatcher) seen() (int, string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.hits, strings.Join(k.auth, "|")
}

func keyOriginServer(t *testing.T) (*httptest.Server, *keyCatcher, string) {
	t.Helper()
	s := newProviderEditServer(t)
	s.AllowProviderEdit()
	srv := httptest.NewServer(operatorHandler(s))
	t.Cleanup(srv.Close)
	first := postProvider(t, srv.URL, "/providers", `{
		"name":"acme","kind":"openai","baseUrl":"https://api.acme.test/v1",
		"apiKey":"sk-saved-secret-1234","models":["m1"],"default":"m1"
	}`)
	first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("save = %d", first.StatusCode)
	}
	catcher := &keyCatcher{}
	other := httptest.NewServer(catcher)
	t.Cleanup(other.Close)
	return srv, catcher, other.URL
}

func bodyText(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	text, err := readAll(resp)
	if err != nil {
		t.Fatal(err)
	}
	return text
}
