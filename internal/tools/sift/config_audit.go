package sift

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type configAuditTool struct {
	root string
}

func newConfigAuditTool(root string) *configAuditTool { return &configAuditTool{root: root} }

func (t *configAuditTool) Name() string { return "config_audit" }
func (t *configAuditTool) Description() string {
	return "Audit security and CI configuration files in the workspace (.github/workflows/*.yml, .env*, MCP configs) for unpinned GitHub Actions, overbroad permissions, insecure non-loopback HTTP endpoints, and risky debug/bind defaults."
}
func (t *configAuditTool) ReadOnly() bool { return true }
func (t *configAuditTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "path": { "type": "string", "description": "Optional relative directory or file within the workspace (default: workspace root)." }
  }
}`)
}

var (
	ghUsesPat            = regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)`)
	ghSHAPat             = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	ghWriteAllPat        = regexp.MustCompile(`^\s*permissions:\s*write-all\b`)
	ghPRTargetPat        = regexp.MustCompile(`\bpull_request_target\b`)
	ghUntrustedInterpPat = regexp.MustCompile(`\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message)`)
	insecureHTTPURLPat   = regexp.MustCompile(`http://([^\s"'/]+)`)
	envDebugPat          = regexp.MustCompile(`(?i)^\s*(?:DEBUG|APP_DEBUG)\s*=\s*(?:true|1|yes)\b`)
	envBindAllPat        = regexp.MustCompile(`(?i)^\s*(?:HOST|BIND|LISTEN)[A-Z0-9_]*\s*=\s*["']?0\.0\.0\.0["']?`)
)

type auditFinding struct {
	Severity string
	File     string
	Line     int
	Rule     string
	Detail   string
}

func (t *configAuditTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path string `json:"path"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return "", fmt.Errorf("config_audit: invalid args: %w", err)
		}
	}
	target, ok := resolveConfinedPath(t.root, args.Path)
	if !ok {
		return "", fmt.Errorf("config_audit: path %q escapes workspace root", args.Path)
	}

	var findings []auditFinding
	checked := 0
	const maxFindings = 150

	_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == "dist" || name == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if len(findings) >= maxFindings {
			return fs.SkipAll
		}
		rel, _ := filepath.Rel(t.root, p)
		relSlash := filepath.ToSlash(rel)
		base := filepath.Base(p)

		switch {
		case strings.HasPrefix(relSlash, ".github/workflows/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
			checked++
			auditWorkflowFile(p, relSlash, &findings)
		case base == ".env" || strings.HasPrefix(base, ".env."):
			if !strings.HasSuffix(base, ".example") && !strings.HasSuffix(base, ".sample") {
				checked++
				auditEnvFile(p, relSlash, &findings)
			}
		case base == "mcp.json" || base == ".mcp.json" || base == "reasonix.toml":
			checked++
			auditMCPOrConfigFile(p, relSlash, &findings)
		}
		return nil
	})

	var b strings.Builder
	fmt.Fprintf(&b, "config_audit: checked %d config file(s), found %d issue(s)\n", checked, len(findings))
	for _, f := range findings {
		fmt.Fprintf(&b, "- [%s] %s:%d (%s) %s\n", f.Severity, f.File, f.Line, f.Rule, f.Detail)
	}
	return b.String(), nil
}

func auditWorkflowFile(absPath, rel string, out *[]auditFinding) {
	f, err := os.Open(absPath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if m := ghUsesPat.FindStringSubmatch(line); len(m) >= 3 {
			if !ghSHAPat.MatchString(m[2]) {
				*out = append(*out, auditFinding{"MEDIUM", rel, lineNo, "gha_unpinned_action", fmt.Sprintf("%s@%s is not pinned to a full commit SHA", m[1], m[2])})
			}
		}
		if ghWriteAllPat.MatchString(line) {
			*out = append(*out, auditFinding{"HIGH", rel, lineNo, "gha_write_all", "workflow grants permissions: write-all"})
		}
		if ghPRTargetPat.MatchString(line) {
			*out = append(*out, auditFinding{"HIGH", rel, lineNo, "gha_pull_request_target", "uses pull_request_target; verify untrusted PR code is never checked out or executed"})
		}
		if ghUntrustedInterpPat.MatchString(line) {
			*out = append(*out, auditFinding{"HIGH", rel, lineNo, "gha_script_injection", "interpolates untrusted github.event field directly; pass via env var instead"})
		}
	}
}

func auditEnvFile(absPath, rel string, out *[]auditFinding) {
	f, err := os.Open(absPath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if envDebugPat.MatchString(line) {
			*out = append(*out, auditFinding{"LOW", rel, lineNo, "env_debug_enabled", "DEBUG mode enabled in env file"})
		}
		if envBindAllPat.MatchString(line) {
			*out = append(*out, auditFinding{"MEDIUM", rel, lineNo, "env_bind_all_interfaces", "binds service to 0.0.0.0"})
		}
	}
}

func auditMCPOrConfigFile(absPath, rel string, out *[]auditFinding) {
	f, err := os.Open(absPath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if m := insecureHTTPURLPat.FindStringSubmatch(line); len(m) >= 2 {
			host := strings.ToLower(m[1])
			if !strings.HasPrefix(host, "127.0.0.1") && !strings.HasPrefix(host, "localhost") && !strings.HasPrefix(host, "[::1]") {
				*out = append(*out, auditFinding{"MEDIUM", rel, lineNo, "insecure_http_endpoint", fmt.Sprintf("non-loopback plaintext http://%s endpoint", host)})
			}
		}
	}
}
