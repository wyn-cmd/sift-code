package browser

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNetworkHeadersRedactedAtCaptureTime(t *testing.T) {
	tb := &tab{
		id:       "t1",
		url:      "https://app.example.com/",
		requests: make(map[string]*Request),
	}
	reqParams, _ := json.Marshal(map[string]any{
		"requestId": "req-1",
		"type":      "Fetch",
		"timestamp": 1.0,
		"request": map[string]any{
			"method": "POST",
			"url":    "https://app.example.com/api/profile",
			"headers": map[string]any{
				"Authorization": "Bearer super-secret-jwt",
				"Cookie":        "session=secret-cookie-value",
				"X-Api-Key":     "sk-secret-1234",
				"Content-Type":  "application/json",
				"X-Trace-Id":    "trace-99",
			},
		},
	})
	tb.onNetwork(event{Method: "Network.requestWillBeSent", Params: reqParams})

	respParams, _ := json.Marshal(map[string]any{
		"requestId": "req-1",
		"response": map[string]any{
			"url":      "https://app.example.com/api/profile",
			"status":   200,
			"mimeType": "application/json",
			"headers": map[string]any{
				"Set-Cookie":    "sid=fresh-secret-cookie; HttpOnly",
				"X-Auth-Token":  "tok-98765",
				"Cache-Control": "no-store",
			},
		},
	})
	tb.onNetwork(event{Method: "Network.responseReceived", Params: respParams})

	s := &Session{tabs: []*tab{tb}, active: tb}
	tb.s = s
	detail, _, err := s.RequestDetail(t.Context(), "t1", "/api/profile")
	if err != nil {
		t.Fatalf("RequestDetail failed: %v", err)
	}
	for _, k := range []string{"Authorization", "Cookie", "X-Api-Key"} {
		if got := detail.ReqHeaders[k]; got != "[REDACTED]" {
			t.Errorf("ReqHeaders[%q] = %q, want [REDACTED]", k, got)
		}
	}
	if detail.ReqHeaders["Content-Type"] != "application/json" || detail.ReqHeaders["X-Trace-Id"] != "trace-99" {
		t.Errorf("non-sensitive request headers altered: %+v", detail.ReqHeaders)
	}
	for _, k := range []string{"Set-Cookie", "X-Auth-Token"} {
		if got := detail.RespHeaders[k]; got != "[REDACTED]" {
			t.Errorf("RespHeaders[%q] = %q, want [REDACTED]", k, got)
		}
	}
	if detail.RespHeaders["Cache-Control"] != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", detail.RespHeaders["Cache-Control"])
	}
	for _, secret := range []string{"super-secret-jwt", "secret-cookie-value", "sk-secret-1234", "fresh-secret-cookie", "tok-98765"} {
		for _, v := range detail.ReqHeaders {
			if strings.Contains(v, secret) {
				t.Errorf("secret %q leaked in ReqHeaders", secret)
			}
		}
		for _, v := range detail.RespHeaders {
			if strings.Contains(v, secret) {
				t.Errorf("secret %q leaked in RespHeaders", secret)
			}
		}
	}
}
