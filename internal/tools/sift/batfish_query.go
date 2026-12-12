package sift

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ErrBatfishRejected means the host refused the question, parameters or directories before contacting Batfish.
var ErrBatfishRejected = errors.New("request refused")

// batfishQuestions are the analyses batfish_query may run. Each reads the uploaded snapshot only and none reaches a device or the network.
var batfishQuestions = []string{
	"initIssues", "fileParseStatus", "parseWarning", "undefinedReferences", "unusedStructures",
	"nodeProperties", "interfaceProperties", "ipOwners", "layer3Edges", "bgpEdges", "ospfEdges",
	"bgpPeerConfiguration", "bgpSessionStatus", "bgpSessionCompatibility", "ospfSessionCompatibility",
	"routes", "bgpRib", "lpmRoutes", "filterLineReachability", "searchFilters", "testFilters",
	"traceroute", "reachability", "detectLoops", "differentialReachability", "compareFilters",
}

const batfishMaxParamBytes = 4 << 10

type batfishQueryTool struct {
	root string
	host *batfishHost
}

func newBatfishQueryTool(root string, ep BatfishEndpoint) *batfishQueryTool {
	return &batfishQueryTool{root: root, host: newBatfishHost(ep)}
}

func (t *batfishQueryTool) Name() string { return "batfish_query" }
func (t *batfishQueryTool) Description() string {
	return "Model network device configs offline with Batfish before a change: parse issues, undefined references, BGP/OSPF session status, routes, ACL line reachability, traceroute and reachability. config_dir is a workspace folder of device configs (or a Batfish snapshot layout); before_dir, when set, is the current state and the answer compares the two. Runs against a local Batfish container on 127.0.0.1; if none is running, the user is asked to approve starting one. Questions: " + strings.Join(batfishQuestions, ", ") + "."
}
func (t *batfishQueryTool) ReadOnly() bool { return true }
func (t *batfishQueryTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["question", "config_dir"],
  "properties": {
    "question": { "type": "string", "description": "Batfish question name, e.g. initIssues, bgpSessionStatus, routes, filterLineReachability, traceroute." },
    "config_dir": { "type": "string", "description": "Workspace-relative folder holding the configs to analyse (the proposed state)." },
    "before_dir": { "type": "string", "description": "Optional workspace-relative folder with the current configs; the answer then shows what changes between before_dir and config_dir. Required by differentialReachability and compareFilters." },
    "parameters": { "type": "object", "description": "The question's own parameters, e.g. {\"nodes\":\"/leaf/\"} or for traceroute {\"startLocation\":\"edge01\",\"headers\":{\"dstIps\":\"10.0.0.1\",\"applications\":\"ssh\"}}." },
    "max_rows": { "type": "integer", "description": "Rows to return (default 200, max 1000)." },
    "timeout_sec": { "type": "integer", "description": "Time for parsing and answering, in seconds (default 300, max 1800). Starting the container is not counted." }
  }
}`)
}

func (t *batfishQueryTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Question   string                     `json:"question"`
		ConfigDir  string                     `json:"config_dir"`
		BeforeDir  string                     `json:"before_dir"`
		Parameters map[string]json.RawMessage `json:"parameters"`
		MaxRows    int                        `json:"max_rows"`
		TimeoutSec int                        `json:"timeout_sec"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("batfish_query: invalid args: %w", err)
	}
	if !slices.Contains(batfishQuestions, args.Question) {
		return "", fmt.Errorf("batfish_query: %w: unknown question %q", ErrBatfishRejected, args.Question)
	}
	for k, v := range args.Parameters {
		if len(v) > batfishMaxParamBytes {
			return "", fmt.Errorf("batfish_query: %w: parameter %s is larger than 4KB", ErrBatfishRejected, k)
		}
	}
	snap, err := buildBatfishSnapshot(t.root, args.ConfigDir)
	if err != nil {
		return "", fmt.Errorf("batfish_query: %w", err)
	}
	var ref batfishSnapshot
	if strings.TrimSpace(args.BeforeDir) != "" {
		if ref, err = buildBatfishSnapshot(t.root, args.BeforeDir); err != nil {
			return "", fmt.Errorf("batfish_query: %w", err)
		}
	}
	if err := t.host.ensure(ctx); err != nil {
		return "", fmt.Errorf("batfish_query: %w", err)
	}
	workCtx, cancel := context.WithTimeout(ctx, clampTimeout(args.TimeoutSec, 300, 1800))
	defer cancel()
	c := t.host.client
	tmpl, err := c.template(workCtx, args.Question)
	if err != nil {
		return "", fmt.Errorf("batfish_query: %w", err)
	}
	name, question, err := instantiateBatfishQuestion(args.Question, tmpl, args.Parameters, ref.name != "")
	if err != nil {
		return "", fmt.Errorf("batfish_query: %w", err)
	}
	if err := c.ensureNetwork(workCtx); err != nil {
		return "", fmt.Errorf("batfish_query: %w", err)
	}
	for _, s := range []batfishSnapshot{snap, ref} {
		if s.name == "" {
			continue
		}
		if err := c.ensureSnapshot(workCtx, s); err != nil {
			return "", fmt.Errorf("batfish_query: %w", err)
		}
	}
	answer, err := c.answer(workCtx, name, question, snap.name, ref.name)
	if err != nil {
		return "", fmt.Errorf("batfish_query: %w", err)
	}
	cols, rows, err := batfishTable(answer)
	if err != nil {
		return "", fmt.Errorf("batfish_query: %w", err)
	}
	label := fmt.Sprintf("batfish_query %s on %s (%d files", args.Question, args.ConfigDir, snap.files)
	if ref.name != "" {
		label += fmt.Sprintf(", compared with %s, %d files", args.BeforeDir, ref.files)
	}
	if snap.skipped+ref.skipped > 0 {
		label += fmt.Sprintf("; %d symlinks or hidden files skipped", snap.skipped+ref.skipped)
	}
	return capRender(renderRows(label+")", cols, rows, clampCount(args.MaxRows, 200, 1000))), nil
}

// instantiateBatfishQuestion sets the template's declared variables from params under a unique instance name. Only declared variables may be set, so a parameter can never reach the question's assertion, exclusions, or class.
func instantiateBatfishQuestion(question string, tmpl json.RawMessage, params map[string]json.RawMessage, differential bool) (string, []byte, error) {
	var q map[string]any
	dec := json.NewDecoder(bytes.NewReader(tmpl))
	dec.UseNumber()
	if err := dec.Decode(&q); err != nil {
		return "", nil, fmt.Errorf("%w: unreadable %s template: %w", ErrBatfishUnavailable, question, err)
	}
	instance, _ := q["instance"].(map[string]any)
	if instance == nil {
		return "", nil, fmt.Errorf("%w: %s template has no instance", ErrBatfishUnavailable, question)
	}
	if d, _ := q["differential"].(bool); d && !differential {
		return "", nil, fmt.Errorf("%w: %s compares two snapshots; set before_dir", ErrBatfishRejected, question)
	}
	vars, _ := instance["variables"].(map[string]any)
	declared := make([]string, 0, len(vars))
	for k := range vars {
		declared = append(declared, k)
	}
	sort.Strings(declared)
	for k, raw := range params {
		v, ok := vars[k].(map[string]any)
		if !ok {
			return "", nil, fmt.Errorf("%w: %s takes parameters %v, not %q", ErrBatfishRejected, question, declared, k)
		}
		var value any
		vd := json.NewDecoder(bytes.NewReader(raw))
		vd.UseNumber()
		if err := vd.Decode(&value); err != nil {
			return "", nil, fmt.Errorf("%w: parameter %s: %w", ErrBatfishRejected, k, err)
		}
		v["value"] = value
	}
	for _, k := range declared {
		v, _ := vars[k].(map[string]any)
		if optional, _ := v["optional"].(bool); !optional && v["value"] == nil {
			return "", nil, fmt.Errorf("%w: %s needs parameter %s", ErrBatfishRejected, question, k)
		}
	}
	id, err := newUUID()
	if err != nil {
		return "", nil, err
	}
	name := "sift_" + question + "_" + strings.ReplaceAll(id, "-", "")[:12]
	instance["instanceName"] = name
	out, err := json.Marshal(q)
	return name, out, err
}

// batfishTable reads the first table of a Batfish answer, keeping the column order Batfish declares.
func batfishTable(answer []byte) ([]string, [][]string, error) {
	var a struct {
		Status   string            `json:"status"`
		Elements []json.RawMessage `json:"answerElements"`
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		return nil, nil, fmt.Errorf("%w: unreadable answer: %w", ErrBatfishUnavailable, err)
	}
	if a.Status != "" && a.Status != "SUCCESS" {
		detail := ""
		if len(a.Elements) > 0 {
			detail = string(a.Elements[0])
		}
		return nil, nil, fmt.Errorf("%w: status %s: %s", ErrBatfishQuestion, a.Status, stderrTail(detail))
	}
	if len(a.Elements) == 0 {
		return nil, nil, nil
	}
	var table struct {
		Metadata struct {
			Columns []struct {
				Name string `json:"name"`
			} `json:"columnMetadata"`
		} `json:"metadata"`
		Rows []map[string]json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(a.Elements[0], &table); err != nil {
		return nil, nil, fmt.Errorf("%w: unreadable answer table: %w", ErrBatfishUnavailable, err)
	}
	cols := make([]string, 0, len(table.Metadata.Columns))
	for _, c := range table.Metadata.Columns {
		cols = append(cols, c.Name)
	}
	rows := make([][]string, 0, len(table.Rows))
	for _, r := range table.Rows {
		row := make([]string, len(cols))
		for i, c := range cols {
			row[i] = batfishCell(r[c])
		}
		rows = append(rows, row)
	}
	return cols, rows, nil
}

// batfishCell flattens Batfish's typed cells by converting a node to its name, an interface to host[iface], a list of strings to a comma list, and anything else to compact JSON.
func batfishCell(raw json.RawMessage) string {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(raw) == 0 || dec.Decode(&v) != nil || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		if host, ok := x["hostname"].(string); ok {
			if iface, ok := x["interface"].(string); ok && len(x) == 2 {
				return host + "[" + iface + "]"
			}
		}
		if name, ok := x["name"].(string); ok && len(x) <= 2 {
			return name
		}
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				parts = nil
				break
			}
			parts = append(parts, s)
		}
		if parts != nil {
			return strings.Join(parts, ", ")
		}
	default:
		return fmt.Sprint(x)
	}
	compact, _ := json.Marshal(v)
	return string(compact)
}
