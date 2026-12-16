package sift

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type secretScanTool struct {
	root string
}

func newSecretScanTool(root string) *secretScanTool { return &secretScanTool{root: root} }

func (t *secretScanTool) Name() string { return "secret_scan" }
func (t *secretScanTool) Description() string {
	return "Scan a file or directory in the workspace for hardcoded secrets, private keys, cloud/API tokens, and high-entropy credentials. Returns masked previews and file:line locations without exposing raw secret values."
}
func (t *secretScanTool) ReadOnly() bool { return true }
func (t *secretScanTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "path": { "type": "string", "description": "Relative file or directory path within the workspace (default: workspace root)." },
    "max_findings": { "type": "integer", "description": "Maximum findings to return (default: 50, max: 200)." },
    "min_entropy": { "type": "number", "description": "Minimum Shannon entropy for generic high-entropy tokens (default: 4.5)." }
  }
}`)
}

type secretRule struct {
	name string
	pat  *regexp.Regexp
}

var secretRules = []secretRule{
	{"pem_private_key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
	{"openai_project_key", regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_-]{20,}\b`)},
	{"anthropic_api_key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
	{"huggingface_token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`)},
	{"groq_api_key", regexp.MustCompile(`\bgsk_[A-Za-z0-9]{40,}\b`)},
	{"xai_api_key", regexp.MustCompile(`\bxai-[A-Za-z0-9]{20,}\b`)},
	{"perplexity_api_key", regexp.MustCompile(`\bpplx-[A-Za-z0-9]{40,}\b`)},
	{"replicate_token", regexp.MustCompile(`\br8_[A-Za-z0-9]{40,}\b`)},
	{"api_key_prefix", regexp.MustCompile(`\b(?:sk|rk)-(?:proj-)?[A-Za-z0-9_-]{16,}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`)},
	{"jwt_token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{"url_credentials", regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]{6,}@`)},
}

var highEntropyAssignPat = regexp.MustCompile(`(?i)\b[A-Za-z0-9_.-]*(?:secret|token|key|password|passwd|auth|credential)[A-Za-z0-9_.-]*\s*[:=]\s*["']?([A-Za-z0-9+/_=-]{20,})["']?`)

type secretFinding struct {
	File    string  `json:"file"`
	Line    int     `json:"line"`
	Rule    string  `json:"rule"`
	Preview string  `json:"preview"`
	Entropy float64 `json:"entropy,omitempty"`
}

func (t *secretScanTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string  `json:"path"`
		MaxFindings int     `json:"max_findings"`
		MinEntropy  float64 `json:"min_entropy"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return "", fmt.Errorf("secret_scan: invalid args: %w", err)
		}
	}
	if args.MaxFindings <= 0 {
		args.MaxFindings = 50
	}
	if args.MaxFindings > 200 {
		args.MaxFindings = 200
	}
	if args.MinEntropy <= 0 {
		args.MinEntropy = 4.5
	}

	target, ok := resolveConfinedPath(t.root, args.Path)
	if !ok {
		return "", fmt.Errorf("secret_scan: path %q escapes workspace root", args.Path)
	}

	var findings []secretFinding
	filesScanned := 0
	const maxFileBytes = 2 << 20

	walkErr := filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "node_modules" || base == "vendor" || base == "dist" || base == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if len(findings) >= args.MaxFindings {
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxFileBytes {
			return nil
		}
		filesScanned++
		rel, _ := filepath.Rel(t.root, p)
		scanFileForSecrets(p, rel, args.MinEntropy, args.MaxFindings, &findings)
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
		return "", walkErr
	}

	var b strings.Builder
	fmt.Fprintf(&b, "secret_scan: scanned %d file(s), found %d potential secret(s)", filesScanned, len(findings))
	if len(findings) >= args.MaxFindings {
		fmt.Fprintf(&b, " (capped at %d)", args.MaxFindings)
	}
	b.WriteByte('\n')
	for _, f := range findings {
		if f.Entropy > 0 {
			fmt.Fprintf(&b, "- %s:%d [%s] (H=%.2f) %s\n", f.File, f.Line, f.Rule, f.Entropy, f.Preview)
		} else {
			fmt.Fprintf(&b, "- %s:%d [%s] %s\n", f.File, f.Line, f.Rule, f.Preview)
		}
	}
	return b.String(), nil
}

func scanFileForSecrets(absPath, relPath string, minEntropy float64, limit int, findings *[]secretFinding) {
	f, err := os.Open(absPath)
	if err != nil {
		return
	}
	defer f.Close()

	// Skip likely binary files by sniffing first 512 bytes for NUL.
	head := make([]byte, 512)
	n, _ := f.Read(head)
	if slices.Contains(head[:n], 0) {
		return
	}
	if _, err := f.Seek(0, 0); err != nil {
		return
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if len(*findings) >= limit {
			return
		}
		line := sc.Text()
		matched := false
		for _, r := range secretRules {
			if m := r.pat.FindString(line); m != "" {
				*findings = append(*findings, secretFinding{
					File:    relPath,
					Line:    lineNo,
					Rule:    r.name,
					Preview: maskToken(m),
				})
				matched = true
				break
			}
		}
		if matched || len(*findings) >= limit {
			continue
		}
		if sub := highEntropyAssignPat.FindStringSubmatch(line); len(sub) >= 2 {
			val := sub[1]
			if h := shannonEntropy(val); h >= minEntropy && hasMixedClasses(val) {
				*findings = append(*findings, secretFinding{
					File:    relPath,
					Line:    lineNo,
					Rule:    "high_entropy_credential",
					Preview: maskToken(val),
					Entropy: h,
				})
			}
		}
	}
}

func maskToken(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := range len(s) {
		counts[s[i]]++
	}
	var h float64
	inv := 1.0 / float64(len(s))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		h -= p * math.Log2(p)
	}
	return h
}

func hasMixedClasses(s string) bool {
	var lower, upper, digit bool
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return (lower && digit) || (upper && digit) || (lower && upper && digit)
}
