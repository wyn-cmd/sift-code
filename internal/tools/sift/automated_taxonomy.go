package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"reasonix/internal/contract/tool"
)

// AutomatedTaxonomyEntry is one stable taxonomy item exposed only to
// automated-mode runs for recall without widening default schemas.
type AutomatedTaxonomyEntry struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Checks string `json:"checks"`
}

var automatedTaxonomy = map[string][]AutomatedTaxonomyEntry{
	"wstg": {
		{"WSTG-INFO-01", "Conduct search engine discovery and reconnaissance", "search engine footprint, exposed paths, cached pages"},
		{"WSTG-INFO-02", "Fingerprint web server", "server banner, headers, error pages, TLS cert"},
		{"WSTG-INFO-03", "Review webserver metas", "robots.txt, sitemap, backup/config files, HTTP methods"},
		{"WSTG-INFO-07", "Map execution paths through application", "routes, parameters, roles, workflow transitions"},
		{"WSTG-ATHN-01", "Test credentials transported over encrypted channel", "login over TLS, secure cookie flags, HSTS"},
		{"WSTG-ATHN-02", "Test default credentials", "default accounts, vendor passwords, login throttling"},
		{"WSTG-ATHZ-01", "Test directory traversal", "path parameters, encoded traversal, canonicalisation"},
		{"WSTG-ATHZ-02", "Test bypassing authorization schema", "horizontal/vertical privilege checks, object ownership"},
		{"WSTG-SESS-01", "Test session token generation", "entropy, predictability, fixation, rotation"},
		{"WSTG-INPV-01", "Test reflected cross-site scripting", "input reflection, context encoding, CSP"},
		{"WSTG-INPV-02", "Test stored cross-site scripting", "persisted input, admin views, output encoding"},
		{"WSTG-INPV-05", "Test SQL injection", "parameterised queries, error/boolean/time proofs, DB rights"},
		{"WSTG-INPV-06", "Test LDAP injection", "filter metacharacters, bind identity, error oracles"},
		{"WSTG-INPV-12", "Test command injection", "shell metacharacters, argument separation, output proof"},
	},
	"attack": {
		{"T1190", "Exploit Public-Facing Application", "reachable web service and confirmed exploit outcome"},
		{"T1059", "Command and Scripting Interpreter", "executed command with observed output"},
		{"T1078", "Valid Accounts", "credential use across role or tenant boundary"},
		{"T1110", "Brute Force", "rate limiting, lockout, credential validation"},
		{"T1133", "External Remote Services", "exposed VPN/RDP/SSH and authentication boundary"},
		{"T1087", "Account Discovery", "enumerable identities or directory responses"},
		{"T1068", "Exploitation for Privilege Escalation", "privilege transition proven by identity/output"},
		{"T1552", "Unsecured Credentials", "readable secret location and demonstrated use"},
		{"T1562", "Impair Defenses", "control bypass with before/after evidence"},
		{"T1210", "Exploitation of Remote Services", "service response and crossed host boundary"},
	},
	"cwe": {
		{"CWE-79", "Cross-site Scripting", "input reaches rendered HTML/JS without context encoding"},
		{"CWE-89", "SQL Injection", "input reaches SQL without parameter binding"},
		{"CWE-22", "Path Traversal", "untrusted path escapes intended root"},
		{"CWE-78", "OS Command Injection", "untrusted input reaches shell command"},
		{"CWE-918", "Server-Side Request Forgery", "user-controlled URL reaches outbound request"},
		{"CWE-287", "Improper Authentication", "auth step skipped or token verification missing"},
		{"CWE-639", "Authorization Bypass Through User-Controlled Key", "object id crosses owner/tenant boundary"},
		{"CWE-352", "Cross-Site Request Forgery", "state change without anti-CSRF binding"},
		{"CWE-502", "Deserialization of Untrusted Data", "untrusted bytes reach native object deserializer"},
		{"CWE-1336", "Improper Neutralization of Special Elements in Template", "user input becomes template source"},
		{"CWE-200", "Exposure of Sensitive Information", "sensitive data returned across trust boundary"},
		{"CWE-434", "Unrestricted Upload of File with Dangerous Type", "uploaded content becomes executable/served"},
	},
}

// AutomatedTaxonomyLookup returns stable taxonomy entries for an automated run.
// An empty query lists the leading entries for the framework.
func AutomatedTaxonomyLookup(framework, query string, limit int) []AutomatedTaxonomyEntry {
	framework = strings.ToLower(strings.TrimSpace(framework))
	entries, ok := automatedTaxonomy[framework]
	if !ok {
		return nil
	}
	if limit <= 0 || limit > 20 {
		limit = 8
	}
	query = strings.ToLower(strings.TrimSpace(query))
	out := make([]AutomatedTaxonomyEntry, 0, min(limit, len(entries)))
	for _, e := range entries {
		if query != "" && !strings.Contains(strings.ToLower(e.ID), query) &&
			!strings.Contains(strings.ToLower(e.Title), query) &&
			!strings.Contains(strings.ToLower(e.Checks), query) {
			continue
		}
		out = append(out, e)
		if len(out) >= limit {
			break
		}
	}
	return out
}

type automatedTaxonomyTool struct{}

func newAutomatedTaxonomyTool() *automatedTaxonomyTool { return &automatedTaxonomyTool{} }

func (*automatedTaxonomyTool) Name() string { return "taxonomy_lookup" }

func (*automatedTaxonomyTool) Description() string {
	return "Look up stable WSTG, MITRE ATT&CK, or CWE entries during an automated run. Use it to turn a suspected weakness into concrete test checks or stable finding mappings; it returns IDs, titles, and structural checks. Only available during an acknowledged automated run."
}

func (*automatedTaxonomyTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["framework"],
  "properties": {
    "framework": { "type": "string", "enum": ["wstg", "attack", "cwe"] },
    "query": { "type": "string", "description": "Optional id or keyword filter." },
    "limit": { "type": "integer", "description": "Entries to return (default 8, max 20)." }
  }
}`)
}

func (*automatedTaxonomyTool) ReadOnly() bool { return true }

func (*automatedTaxonomyTool) Sequential(context.Context, json.RawMessage) bool { return true }

func (*automatedTaxonomyTool) PlanModeSafe() bool { return true }

func (*automatedTaxonomyTool) ProviderVisible(ctx context.Context) bool {
	_, ok := tool.AutomatedCallFrom(ctx)
	return ok
}

var noActiveAutomatedTaxonomy = tool.Refusal{
	Code:    "automated.no_active_run",
	Message: "taxonomy_lookup is only available during an active acknowledged automated run — no lookup was performed",
}

func (*automatedTaxonomyTool) Unavailable(context.Context) tool.Refusal {
	return noActiveAutomatedTaxonomy
}

func (t *automatedTaxonomyTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	if _, ok := tool.AutomatedCallFrom(ctx); !ok {
		return "", noActiveAutomatedTaxonomy
	}
	var a struct {
		Framework string `json:"framework"`
		Query     string `json:"query"`
		Limit     int    `json:"limit"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("taxonomy_lookup: invalid args: %w", err)
	}
	entries := AutomatedTaxonomyLookup(a.Framework, a.Query, a.Limit)
	if len(entries) == 0 {
		return "taxonomy_lookup: no entries matched\n", nil
	}
	var b strings.Builder
	framework := strings.ToLower(strings.TrimSpace(a.Framework))
	for _, e := range entries {
		fmt.Fprintf(&b, "%s %s — %s: %s\n", framework, e.ID, e.Title, e.Checks)
	}
	return capRender(b.String()), nil
}
