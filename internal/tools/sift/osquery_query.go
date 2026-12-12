package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// osqueryDisabledTables reach the network or start host-side work when read and are passed to osqueryi as --disable_tables.
var osqueryDisabledTables = []string{
	"curl", "curl_certificate", "carves", "prometheus_metrics",
	"ec2_instance_metadata", "ec2_instance_tags", "azure_instance_metadata",
	"azure_instance_tags", "ycloud_instance_metadata",
}

type osqueryQueryTool struct{ h scannerHost }

func newOsqueryQueryTool(h scannerHost) *osqueryQueryTool { return &osqueryQueryTool{h: h} }

func (t *osqueryQueryTool) Name() string { return "osquery_query" }
func (t *osqueryQueryTool) Description() string {
	return "Query live host state (processes, listening_ports, routes, interface_addresses, users, crontab, kernel_modules, ...) with osqueryi. Accepts exactly one SELECT statement (a leading WITH is allowed); anything else is refused before osqueryi starts. Extensions, events and network-reaching tables (curl, cloud metadata, carves) are disabled; rows and time are capped."
}
func (t *osqueryQueryTool) ReadOnly() bool { return true }
func (t *osqueryQueryTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["query"],
  "properties": {
    "query": { "type": "string", "description": "One osquery SQL SELECT statement, e.g. SELECT pid, name, port FROM listening_ports JOIN processes USING (pid)." },
    "max_rows": { "type": "integer", "description": "Rows to return (default 200, max 1000)." },
    "timeout_sec": { "type": "integer", "description": "Timeout in seconds (default 30, max 120)." }
  }
}`)
}

func (t *osqueryQueryTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Query      string `json:"query"`
		MaxRows    int    `json:"max_rows"`
		TimeoutSec int    `json:"timeout_sec"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("osquery_query: invalid args: %w", err)
	}
	maxRows := clampCount(args.MaxRows, 200, 1000)
	argv, err := osqueryArgv(args.Query, maxRows)
	if err != nil {
		return "", fmt.Errorf("osquery_query: %w", err)
	}
	res, err := t.h.run(ctx, "osqueryi", argv, nil, clampTimeout(args.TimeoutSec, 30, 120))
	if err != nil {
		return "", fmt.Errorf("osquery_query: %w", err)
	}
	if res.exitCode != 0 {
		return "", fmt.Errorf("osquery_query: %w (exit %d): %s", ErrScannerOutput, res.exitCode, stderrTail(res.stderr))
	}
	if res.truncated {
		return "", fmt.Errorf("osquery_query: %w: output exceeded 16MB; narrow the SELECT or lower max_rows", ErrScannerOutput)
	}
	cols, rows, err := parseJSONRows(res.stdout)
	if err != nil {
		return "", fmt.Errorf("osquery_query: %w: %w: %s", ErrScannerOutput, err, stderrTail(res.stderr))
	}
	return capRender(renderRows("osquery_query", cols, rows, maxRows)), nil
}

// osqueryArgv validates query and wraps it so osqueryi stops one row past the cap, which lets the renderer detect dropped rows.
func osqueryArgv(query string, maxRows int) ([]string, error) {
	stmt, err := singleSelect(query)
	if err != nil {
		return nil, err
	}
	wrapped := "SELECT * FROM (" + stmt + "\n) LIMIT " + strconv.Itoa(maxRows+1)
	return []string{
		"--json",
		"--disable_extensions",
		"--disable_events",
		"--disable_database",
		"--disable_logging",
		"--disable_carver",
		"--disable_tables=" + strings.Join(osqueryDisabledTables, ","),
		wrapped,
	}, nil
}
