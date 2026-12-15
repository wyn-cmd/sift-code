package serve

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/model/billing"
	"reasonix/internal/session/control"
)

func editBalance(t *testing.T, srv *httptest.Server, fields string) (int, string) {
	t.Helper()
	resp := postProvider(t, srv.URL, "/providers/edit", `{"name":"rich","models":["alpha","beta"],"default":"alpha",`+fields+`}`)
	defer resp.Body.Close()
	body, _ := readAllString(resp)
	return resp.StatusCode, body
}

func readBalanceLedger(t *testing.T) string {
	t.Helper()
	data, _ := os.ReadFile(filepath.Join(filepath.Dir(config.UserConfigPath()), "provider-keys.json"))
	return string(data)
}

func storedRich(t *testing.T) *config.ProviderEntry {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := cfg.Provider("rich")
	if !ok {
		t.Fatal("the provider disappeared")
	}
	return entry
}

// A relay with an address and no format reads as "not configured": the answer
// is a typed conflict, not a decode in somebody else's shape, and the endpoint
// is never asked, so the key is never sent to it.
func TestWalletOnAnUndeclaredHostSaysNotConfiguredAndNeverAsks(t *testing.T) {
	var hits atomic.Int64
	wallet := walletStub(t, &hits, nil)
	dir := testenv.TempDir(t)
	bc := NewBroadcaster()
	ctrl := control.New(control.Options{Sink: bc, SessionDir: dir, Balance: billing.NewCache(nil, wallet.URL, "", "")})
	srv := httptest.NewServer(operatorHandler(New(ctrl, bc)))
	t.Cleanup(srv.Close)
	status, _, refusal := readWallet(t, srv)
	if status != http.StatusConflict || refusal.Code != "wallet.format_not_declared" {
		t.Fatalf("wallet = %d %q, want 409 wallet.format_not_declared", status, refusal.Code)
	}
	if hits.Load() != 0 {
		t.Fatalf("the wallet endpoint was asked %d times without a declared format", hits.Load())
	}
}
