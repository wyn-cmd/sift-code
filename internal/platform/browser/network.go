package browser

import (
	"context"
	"fmt"
	"maps"
	"strings"
)

// maxRequests is how many requests one tab remembers. A page that polls makes
// thousands of them, and what an agent reads is the recent ones.
const maxRequests = 200

const maxNetworkBodyPreview = 16 << 10

// Request is one thing a page asked the network for, as far as the browser has
// said. Sensitive headers (Cookie, Authorization, Set-Cookie, API keys/tokens)
// are redacted at capture time so credentials never enter session transcripts.
type Request struct {
	Method string
	URL    string
	Kind   string // document, script, xhr, fetch, image, …
	Status int    // 0 until a response arrives
	Mime   string
	Bytes  int64
	Failed string // what the browser said when nothing arrived
	Millis int64

	// Page is which document of this tab asked: the list outlives a navigation,
	// and a 404 the page before this one collected is not this page's.
	Page int64

	reqHeaders  map[string]string
	respHeaders map[string]string
	id          string
	start       float64 // the browser's own clock, in seconds
}

// RequestDetail is the redacted inspection view of one captured browser request
// and its text response body (fetched on demand via CDP Network.getResponseBody).
type RequestDetail struct {
	Request
	ReqHeaders  map[string]string
	RespHeaders map[string]string
	RespBody    string
}

// Requests answers what a tab asked the network for, oldest first.
func (s *Session) Requests(tabID string) ([]Request, TabInfo, error) {
	t, err := s.tab(tabID)
	if err != nil {
		return nil, TabInfo{}, err
	}
	t.mu.Lock()
	out := make([]Request, 0, len(t.netlog))
	for _, r := range t.netlog {
		out = append(out, *r)
	}
	t.mu.Unlock()
	return out, t.info(false), nil
}

// RequestDetail returns redacted request/response headers and a capped text
// response body for the newest request on tabID whose URL contains match (or
// the newest request when match is empty).
func (s *Session) RequestDetail(ctx context.Context, tabID, match string) (RequestDetail, TabInfo, error) {
	t, err := s.tab(tabID)
	if err != nil {
		return RequestDetail{}, TabInfo{}, err
	}
	if err := t.checkCurrentURL(); err != nil {
		return RequestDetail{}, TabInfo{}, err
	}
	needle := strings.ToLower(strings.TrimSpace(match))
	t.mu.Lock()
	var picked *Request
	for i := len(t.netlog) - 1; i >= 0; i-- {
		r := t.netlog[i]
		if needle == "" || strings.Contains(strings.ToLower(r.URL), needle) {
			cp := *r
			cp.reqHeaders = maps.Clone(r.reqHeaders)
			cp.respHeaders = maps.Clone(r.respHeaders)
			picked = &cp
			break
		}
	}
	t.mu.Unlock()
	if picked == nil {
		if needle != "" {
			return RequestDetail{}, TabInfo{}, fail(CodeBadStep, "no captured request URL matched %q", match)
		}
		return RequestDetail{}, TabInfo{}, fail(CodeBadStep, "the page has no captured requests yet")
	}

	detail := RequestDetail{
		Request:     *picked,
		ReqHeaders:  picked.reqHeaders,
		RespHeaders: picked.respHeaders,
	}
	if picked.id != "" && picked.Status > 0 && t.eng != nil && t.eng.conn != nil {
		var bodyResp struct {
			Body          string `json:"body"`
			Base64Encoded bool   `json:"base64Encoded"`
		}
		if err := t.call(ctx, "Network.getResponseBody", map[string]any{"requestId": picked.id}, &bodyResp); err == nil {
			if bodyResp.Base64Encoded {
				detail.RespBody = fmt.Sprintf("[binary/base64 response: %d encoded chars]", len(bodyResp.Body))
			} else if len(bodyResp.Body) > maxNetworkBodyPreview {
				detail.RespBody = bodyResp.Body[:maxNetworkBodyPreview] + "\n...[truncated]"
			} else {
				detail.RespBody = bodyResp.Body
			}
		}
	}
	return detail, t.info(false), nil
}

func isSensitiveBrowserHeader(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token":
		return true
	}
	for _, frag := range []string{"token", "secret", "cookie", "auth", "api-key", "apikey", "session"} {
		if strings.Contains(low, frag) {
			return true
		}
	}
	return false
}

func redactHeaderMap(raw map[string]any) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if isSensitiveBrowserHeader(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = fmt.Sprint(v)
	}
	return out
}

func (t *tab) requestStarted(id, method, url, kind string, at float64, headers map[string]any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := &Request{
		Method:     method,
		URL:        url,
		Kind:       kind,
		Page:       t.navigated,
		reqHeaders: redactHeaderMap(headers),
		id:         id,
		start:      at,
	}
	t.requests[id] = r
	t.netlog = append(t.netlog, r)
	if len(t.netlog) > maxRequests {
		delete(t.requests, t.netlog[0].id)
		t.netlog = t.netlog[1:]
	}
}

func (t *tab) requestResponded(id string, status int, mime string, headers map[string]any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.requests[id]; ok {
		r.Status, r.Mime = status, mime
		if len(headers) > 0 {
			r.respHeaders = redactHeaderMap(headers)
		}
	}
}

func (t *tab) requestEnded(id string, at float64, size int64, failed string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r, ok := t.requests[id]
	if !ok {
		return
	}
	r.Failed = failed
	if size > 0 {
		r.Bytes = size
	}
	if at > r.start {
		r.Millis = int64((at - r.start) * 1000)
	}
}

// requestName is how a request is named in a page's log, which is written for a
// person to read rather than for this list.
func (t *tab) requestName(id, fallback string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.requests[id]; ok {
		return r.Method + " " + r.URL
	}
	return fallback
}
