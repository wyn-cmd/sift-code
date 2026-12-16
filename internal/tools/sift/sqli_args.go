package sift

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

type sqliArgs struct {
	Target      string `json:"target"`
	RequestFile string `json:"request_file"`
	Data        string `json:"data"`
	Level       int    `json:"level"`
	Risk        int    `json:"risk"`
	Technique   string `json:"technique"`
	DBMS        string `json:"dbms"`
	Action      string `json:"action"`
	SQLQuery    string `json:"sql_query"`
	OSCommand   string `json:"os_command"`
	FileRead    string `json:"file_read"`
	FileWrite   string `json:"file_write"`
	FileDest    string `json:"file_dest"`
	Database    string `json:"database"`
	Table       string `json:"table"`
	Columns     string `json:"columns"`
	TimeoutMin  int    `json:"timeout_min"`
}

type sqliPlan struct {
	action    string
	label     string
	attack    bool
	level     int
	risk      int
	technique string
	data      string
	flags     []string
}

func (p sqliPlan) profile() string {
	return fmt.Sprintf("%s (level %d, risk %d, technique %s)", p.label, p.level, p.risk, p.technique)
}

var sqliDBMSNames = map[string]string{
	"mysql": "MySQL", "mssql": "MSSQL", "oracle": "Oracle", "postgresql": "PostgreSQL", "sqlite": "SQLite",
	"firebird": "Firebird", "db2": "DB2", "informix": "Informix", "sybase": "Sybase", "hsqldb": "HSQLDB",
	"h2": "H2", "access": "Access", "derby": "Derby", "maxdb": "MaxDB", "altibase": "Altibase", "cubrid": "Cubrid",
}

var sqliActions = map[string]struct {
	label  string
	attack bool
	flag   string
	field  string
}{
	"detect":       {"detection", false, "", ""},
	"fingerprint":  {"fingerprint", false, "-f", ""},
	"current_db":   {"current database", true, "--current-db", ""},
	"current_user": {"current user", true, "--current-user", ""},
	"hostname":     {"host name", true, "--hostname", ""},
	"privileges":   {"privilege enumeration", true, "--privileges", ""},
	"dbs":          {"database enumeration", true, "--dbs", ""},
	"tables":       {"table enumeration", true, "--tables", ""},
	"columns":      {"column enumeration", true, "--columns", ""},
	"schema":       {"schema enumeration", true, "--schema", ""},
	"dump":         {"table dump", true, "--dump", ""},
	"dump_all":     {"all database dump", true, "--dump-all", ""},
	"users":        {"user enumeration", true, "--users", ""},
	"passwords":    {"password hash dump", true, "--passwords", ""},
	"sql_query":    {"SQL query", true, "--sql-query", "sql_query"},
	"os_command":   {"OS command", true, "--os-cmd", "os_command"},
	"file_read":    {"remote file read", true, "--file-read", "file_read"},
	"file_write":   {"remote file write", true, "--file-write", "file_write"},
}

func (a sqliArgs) plan(h scannerHost) (sqliPlan, error) {
	actionName := strings.ToLower(strings.TrimSpace(a.Action))
	if actionName == "" {
		actionName = "detect"
	}
	action, ok := sqliActions[actionName]
	if !ok {
		return sqliPlan{}, fmt.Errorf("%w: unknown action %q", ErrSqliRejected, a.Action)
	}
	level, risk, technique, err := a.planDefaults()
	if err != nil {
		return sqliPlan{}, err
	}
	plan := sqliPlan{action: actionName, label: action.label, attack: action.attack, level: level, risk: risk, technique: technique}
	if err := a.planData(&plan); err != nil {
		return sqliPlan{}, err
	}
	if strings.TrimSpace(a.DBMS) != "" {
		dbms, ok := sqliDBMSNames[strings.ToLower(strings.TrimSpace(a.DBMS))]
		if !ok {
			return sqliPlan{}, fmt.Errorf("%w: unknown dbms %q", ErrSqliRejected, a.DBMS)
		}
		plan.flags = append(plan.flags, "--dbms", dbms)
	}
	if action.flag != "" {
		plan.flags = append(plan.flags, action.flag)
	}
	valueFlags, err := a.actionFlags(h, actionName, action.field)
	if err != nil {
		return sqliPlan{}, err
	}
	plan.flags = append(plan.flags, valueFlags...)
	filters, err := a.filterFlags()
	if err != nil {
		return sqliPlan{}, err
	}
	plan.flags = append(plan.flags, filters...)
	return plan, nil
}

func (a sqliArgs) planDefaults() (level, risk int, technique string, err error) {
	level = a.Level
	if level == 0 {
		level = 1
	}
	if level < 1 || level > 5 {
		return 0, 0, "", fmt.Errorf("%w: level must be 1 to 5", ErrSqliRejected)
	}
	risk = a.Risk
	if risk == 0 {
		risk = 1
	}
	if risk < 1 || risk > 3 {
		return 0, 0, "", fmt.Errorf("%w: risk must be 1 to 3", ErrSqliRejected)
	}
	technique = strings.ToUpper(strings.TrimSpace(a.Technique))
	if technique == "" {
		technique = "BEUSTQ"
	}
	if err := checkSqliTechnique(technique); err != nil {
		return 0, 0, "", err
	}
	return level, risk, technique, nil
}

func (a sqliArgs) planData(plan *sqliPlan) error {
	if strings.TrimSpace(a.RequestFile) != "" && strings.TrimSpace(a.Data) != "" {
		return fmt.Errorf("%w: pass data inside request_file or as data, not both", ErrSqliRejected)
	}
	plan.data = a.Data
	if len(plan.data) > sqliMaxFreeText || strings.ContainsRune(plan.data, 0) {
		return fmt.Errorf("%w: data is too long or contains a NUL byte", ErrSqliRejected)
	}
	return nil
}

func (a sqliArgs) actionFlags(h scannerHost, actionName, field string) ([]string, error) {
	value := ""
	switch field {
	case "sql_query":
		value = a.SQLQuery
	case "os_command":
		value = a.OSCommand
	case "file_read":
		value = a.FileRead
	case "file_write":
		value = a.FileWrite
	}
	if field == "" {
		return nil, nil
	}
	if strings.TrimSpace(value) == "" {
		return nil, fmt.Errorf("%w: action %q needs %s", ErrSqliRejected, actionName, field)
	}
	if field != "file_write" {
		if err := checkSqliFreeText(field, value); err != nil {
			return nil, err
		}
		return []string{value}, nil
	}
	rel, err := h.confine(value, "")
	if err != nil {
		return nil, fmt.Errorf("file_write %q: %w", value, err)
	}
	if err := checkSqliFreeText("file_dest", a.FileDest); err != nil {
		return nil, err
	}
	return []string{rel, "--file-dest", a.FileDest}, nil
}

func (a sqliArgs) filterFlags() ([]string, error) {
	var out []string
	for _, f := range []struct {
		name, flag, value string
	}{{"database", "-D", a.Database}, {"table", "-T", a.Table}, {"columns", "-C", a.Columns}} {
		if strings.TrimSpace(f.value) == "" {
			continue
		}
		if err := checkSqliIdentifier(f.name, f.value); err != nil {
			return nil, err
		}
		out = append(out, f.flag, f.value)
	}
	return out, nil
}

const sqliMaxFreeText = 4096

func checkSqliTechnique(t string) error {
	seen := map[rune]bool{}
	for _, r := range t {
		if !strings.ContainsRune("BEUSTQ", r) || seen[r] {
			return fmt.Errorf("%w: technique must be one or more distinct letters from BEUSTQ", ErrSqliRejected)
		}
		seen[r] = true
	}
	return nil
}

func checkSqliFreeText(name, value string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return fmt.Errorf("%w: %s is required", ErrSqliRejected, name)
	}
	if len(v) > sqliMaxFreeText || strings.ContainsRune(v, 0) || strings.HasPrefix(v, "-") {
		return fmt.Errorf("%w: %s is too long, contains NUL, or starts with '-'", ErrSqliRejected, name)
	}
	for _, r := range v {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return fmt.Errorf("%w: %s contains control characters", ErrSqliRejected, name)
		}
	}
	return nil
}

func checkSqliIdentifier(name, value string) error {
	v := strings.TrimSpace(value)
	if v == "" || len(v) > 128 || strings.HasPrefix(v, "-") {
		return fmt.Errorf("%w: %s is not a valid identifier", ErrSqliRejected, name)
	}
	for _, r := range v {
		if unicode.IsControl(r) || strings.ContainsRune(";&|`\"'\\", r) {
			return fmt.Errorf("%w: %s contains unsupported characters", ErrSqliRejected, name)
		}
	}
	return nil
}

func sqliRateDelay(rate int) string {
	if rate < 1 {
		rate = 1
	}
	return strconv.FormatFloat(1/float64(rate), 'f', 3, 64)
}
