package sift

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
)

// httpRequestFileMax bounds a workspace HTTP request file read by the active web tools.
const httpRequestFileMax = 2 << 20

type httpHeader struct {
	name  string
	value string
}

// httpRequestFile is the parsed request line, headers & body of a workspace HTTP
// request file. Sensitive values are collected into secrets & never returned raw.
type httpRequestFile struct {
	method  string
	target  string
	host    string
	headers []httpHeader
	body    string
	secrets []string
}

func parseHTTPRequestFile(raw []byte) (httpRequestFile, error) {
	text := strings.ReplaceAll(strings.ToValidUTF8(string(raw), ""), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return httpRequestFile{}, fmt.Errorf("%w: request file is empty", ErrScanRejected)
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 || !strings.HasPrefix(fields[len(fields)-1], "HTTP/") {
		return httpRequestFile{}, fmt.Errorf("%w: request file's first line is not an HTTP request", ErrScanRejected)
	}
	req := httpRequestFile{method: strings.ToUpper(fields[0]), target: fields[1]}
	var hostRaw string
	bodyAt := len(lines)
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			bodyAt = i + 1
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		lower := strings.ToLower(name)
		req.headers = append(req.headers, httpHeader{name: lower, value: value})
		if lower == "host" {
			hostRaw = value
		}
	}
	if hostRaw == "" {
		return httpRequestFile{}, fmt.Errorf("%w: request file has no Host header", ErrScanRejected)
	}
	host, err := requestFileHost(hostRaw)
	if err != nil {
		return httpRequestFile{}, err
	}
	req.host = host
	if bodyAt < len(lines) {
		req.body = strings.TrimSpace(strings.Join(lines[bodyAt:], "\n"))
	}
	return req, nil
}

func (r httpRequestFile) header(name string) string {
	for _, h := range r.headers {
		if h.name == name {
			return h.value
		}
	}
	return ""
}

// addSecretHeaders records the values of headers the caller treats as sensitive,
// plus the individual values of any cookie header.
func (r *httpRequestFile) addSecretHeaders(sensitive func(string) bool) {
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) >= 4 && !slices.Contains(r.secrets, v) {
			r.secrets = append(r.secrets, v)
		}
	}
	for _, h := range r.headers {
		if !sensitive(h.name) {
			continue
		}
		add(h.value)
		if h.name == "cookie" {
			for _, pair := range strings.Split(h.value, ";") {
				if _, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
					add(value)
				}
			}
		}
	}
}

// addSecretBody records body values & form parameters as secrets.
func (r *httpRequestFile) addSecretBody() {
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) >= 4 && !slices.Contains(r.secrets, v) {
			r.secrets = append(r.secrets, v)
		}
	}
	if r.body == "" {
		return
	}
	add(r.body)
	for _, pair := range strings.Split(r.body, "&") {
		if _, value, ok := strings.Cut(pair, "="); ok {
			add(value)
		}
	}
}

func (r *httpRequestFile) sortSecrets() {
	slices.SortFunc(r.secrets, func(a, b string) int { return len(b) - len(a) })
}

func requestFileHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: request file Host is empty", ErrScanRejected)
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	host := strings.ToLower(strings.Trim(raw, "[]"))
	if host == "" || strings.ContainsAny(host, " \t/@,;") {
		return "", fmt.Errorf("%w: request file Host %q is not one host", ErrScanRejected, raw)
	}
	return host, nil
}

var requestANSIPattern = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// redactRequestSecrets replaces sensitive request values in a string.
func redactRequestSecrets(s string, secrets []string) string {
	for _, secret := range secrets {
		if len(secret) >= 4 {
			s = strings.ReplaceAll(s, secret, "[REQUEST DATA REDACTED]")
		}
	}
	return s
}

// sanitizeRequestOutput strips terminal escapes & replaces request-file secrets.
func sanitizeRequestOutput(raw []byte, secrets []string) string {
	s := strings.ToValidUTF8(string(raw), "")
	s = requestANSIPattern.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = redactRequestSecrets(s, secrets)
	return strings.TrimSpace(s)
}
