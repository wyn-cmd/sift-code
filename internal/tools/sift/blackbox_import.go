package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type harDoc struct {
	Log harLog `json:"log"`
}

type harLog struct {
	Entries []harEntry `json:"entries"`
}

type harEntry struct {
	Request harRequest `json:"request"`
}

type harRequest struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Headers []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"headers"`
	PostData struct {
		MimeType string `json:"mimeType"`
		Text     string `json:"text"`
	} `json:"postData"`
}

func (t *blackboxWebTool) execImport(ctx context.Context, a blackboxArgs) (string, error) {
	rel := strings.TrimSpace(a.Path)
	if rel == "" {
		return "", fmt.Errorf("blackbox_web: path is required for action=import")
	}
	abs, ok := resolveConfinedPath(t.root, rel)
	if !ok {
		return "", fmt.Errorf("blackbox_web: %q: %w", rel, ErrPathOutsideWorkspace)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > httpRequestFileMax {
		return "", fmt.Errorf("blackbox_web: import file must be a regular file under 2MiB")
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	trimmed := strings.TrimSpace(string(raw))
	var summary, host, method, target string
	var out []byte
	if strings.HasPrefix(trimmed, "{") {
		var doc harDoc
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Log.Entries) == 0 {
			return "", fmt.Errorf("blackbox_web: import file is not a HAR document with entries")
		}
		if a.HarIndex < 0 || a.HarIndex >= len(doc.Log.Entries) {
			return "", fmt.Errorf("blackbox_web: har_index %d is outside 0..%d", a.HarIndex, len(doc.Log.Entries)-1)
		}
		req := doc.Log.Entries[a.HarIndex].Request
		built, meta, err := buildHarRawRequest(req)
		if err != nil {
			return "", fmt.Errorf("blackbox_web: %w", err)
		}
		out = built
		summary = fmt.Sprintf("imported HAR entry %d", a.HarIndex)
		host, method, target = meta.host, meta.method, meta.target
	} else {
		req, err := parseHTTPRequestFile(raw)
		if err != nil {
			return "", fmt.Errorf("blackbox_web: %w", err)
		}
		out = raw
		summary = "imported raw request"
		host, method, target = req.host, req.method, req.target
	}
	names := sensitiveHeaderNames(out)
	relOut := filepath.ToSlash(filepath.Join(".sift", "requests", "import-"+time.Now().UTC().Format("20060102T150405.000000000Z")+".http"))
	absOut := filepath.Join(t.root, filepath.FromSlash(relOut))
	if err := os.MkdirAll(filepath.Dir(absOut), 0o700); err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	if err := os.WriteFile(absOut, out, 0o600); err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	newLedger(t.root).artifactFor(ctx, "blackbox_web", host, relOut, out)
	sensitive := "none"
	if len(names) > 0 {
		sensitive = strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s -> %s (method=%s host=%s target=%s headers=%d body_bytes=%d sensitive_headers=[%s])\nsensitive values stay in the 0600 request file and are not echoed here\n",
		summary, relOut, method, host, target, countHeaderLines(out), len(requestBodyOf(out)), sensitive), nil
}

type harRequestMeta struct {
	host, method, target string
}

func buildHarRawRequest(req harRequest) ([]byte, harRequestMeta, error) {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, harRequestMeta{}, fmt.Errorf("HAR entry URL is not a valid http(s) URL")
	}
	target := u.RequestURI()
	if target == "" {
		target = "/"
	}
	body := req.PostData.Text
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, target)
	fmt.Fprintf(&b, "Host: %s\r\n", u.Host)
	hasContentType := false
	for _, h := range req.Headers {
		name := strings.TrimSpace(h.Name)
		value := strings.TrimSpace(h.Value)
		if name == "" || strings.HasPrefix(name, ":") {
			continue
		}
		low := strings.ToLower(name)
		switch low {
		case "host", "content-length", "connection", "transfer-encoding", "proxy-connection", ":authority":
			continue
		}
		if low == "content-type" {
			hasContentType = true
		}
		if strings.ContainsAny(name, "\r\n\x00") || strings.ContainsAny(value, "\r\n\x00") {
			return nil, harRequestMeta{}, fmt.Errorf("HAR header contains control characters")
		}
		fmt.Fprintf(&b, "%s: %s\r\n", name, value)
	}
	if body != "" {
		if !hasContentType && req.PostData.MimeType != "" && !strings.ContainsAny(req.PostData.MimeType, "\r\n\x00") {
			fmt.Fprintf(&b, "Content-Type: %s\r\n", req.PostData.MimeType)
		}
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	raw := []byte(b.String())
	if _, err := parseHTTPRequestFile(raw); err != nil {
		return nil, harRequestMeta{}, err
	}
	return raw, harRequestMeta{host: u.Host, method: method, target: target}, nil
}

func sensitiveHeaderNames(raw []byte) []string {
	seen := map[string]bool{}
	var out []string
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			break
		}
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(name))
		if !seen[low] && sqliSensitiveHeader(low) {
			seen[low] = true
			out = append(out, low)
		}
	}
	sort.Strings(out)
	return out
}

func countHeaderLines(raw []byte) int {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	n := 0
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			break
		}
		n++
	}
	return n
}

func requestBodyOf(raw []byte) []byte {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	_, body, ok := strings.Cut(text, "\n\n")
	if !ok {
		return nil
	}
	return []byte(body)
}
