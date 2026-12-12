package config

import "testing"

func TestMCPJSONCarriesReadOnly(t *testing.T) {
	got, err := ParseMCPServersJSON([]byte(`{"mcpServers":{"netbox":{"command":"uvx","args":["netbox-mcp-server@1.5.1"],"read_only":true},"fs":{"command":"fs-mcp"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	ro := map[string]bool{}
	for _, e := range got {
		ro[e.Name] = e.ReadOnly
	}
	if !ro["netbox"] || ro["fs"] {
		t.Fatalf("read_only per server = %v", ro)
	}
}
