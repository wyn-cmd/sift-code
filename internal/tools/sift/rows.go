package sift

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

const rowsMaxCell = 512

// parseJSONRows reads a JSON array of flat objects, keeping column order as printed.
func parseJSONRows(out []byte) ([]string, [][]string, error) {
	var objs []json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(out), &objs); err != nil {
		return nil, nil, err
	}
	var cols []string
	index := map[string]int{}
	rows := make([][]string, 0, len(objs))
	for _, obj := range objs {
		dec := json.NewDecoder(bytes.NewReader(obj))
		dec.UseNumber()
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return nil, nil, fmt.Errorf("row is not an object")
		}
		row := make([]string, len(cols))
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return nil, nil, err
			}
			key, _ := tok.(string)
			var v any
			if err := dec.Decode(&v); err != nil {
				return nil, nil, err
			}
			i, ok := index[key]
			if !ok {
				i = len(cols)
				index[key] = i
				cols = append(cols, key)
			}
			for len(row) <= i {
				row = append(row, "")
			}
			switch v.(type) {
			case nil:
			case map[string]any, []any:
				nested, _ := json.Marshal(v)
				row[i] = string(nested)
			default:
				row[i] = fmt.Sprint(v)
			}
		}
		rows = append(rows, row)
	}
	return cols, rows, nil
}

// renderRows prints rows as a tab-separated table under a one-line count.
func renderRows(label string, cols []string, rows [][]string, maxRows int) string {
	var b strings.Builder
	shown := rows
	if len(shown) > maxRows {
		shown = shown[:maxRows]
	}
	fmt.Fprintf(&b, "%s: %d rows", label, len(shown))
	if len(rows) > maxRows {
		fmt.Fprintf(&b, " (more rows exist; capped at max_rows=%d)", maxRows)
	}
	b.WriteString("\n")
	if len(cols) == 0 {
		return b.String()
	}
	b.WriteString(strings.Join(cols, "\t") + "\n")
	for _, row := range shown {
		cells := make([]string, len(cols))
		for i := range cols {
			if i < len(row) {
				cells[i] = rowCell(row[i])
			}
		}
		b.WriteString(strings.Join(cells, "\t") + "\n")
	}
	return b.String()
}

func rowCell(s string) string {
	s = strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r").Replace(s)
	if len(s) > rowsMaxCell {
		s = s[:rowsMaxCell] + "..."
	}
	return s
}
