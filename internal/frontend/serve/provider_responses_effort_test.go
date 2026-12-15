package serve

import (
	"os"
	"testing"

	"reasonix/internal/contract/config"
)

const responsesRelayConfig = `default_model = "relay/gpt-5.5"

[[providers]]
name = "relay"
kind = "responses"
base_url = "https://www.dmxapi.cn/v1"
models = ["gpt-5.5"]
default = "gpt-5.5"
api_key_env = "RICH_API_KEY"
`

func newResponsesRelayServer(t *testing.T) string {
	t.Helper()
	srv := newRichProviderServer(t)
	if err := os.WriteFile(config.UserConfigPath(), []byte(responsesRelayConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL
}
