package sift

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	nethtml "golang.org/x/net/html"
)

// webCrawlNativeMaxPages bounds the fallback crawler when the model asks for
// more than this, or nothing.
const webCrawlNativeMaxPages = 25
const webCrawlNativeMaxPagesCap = 100
const webCrawlNativeBodyCap = 2 << 20

// webCrawlNativeCrawl is the fallback backend when ZAP is unavailable or
// declined: a bounded same-origin crawler plus a security-header & cookie-flag
// audit. It is not a claim of OWASP Top 10 coverage; only the ZAP backend is.
// Confinement here is an in-process allow-listed dialer, not the OS sandbox:
// this backend never starts a subprocess.
func webCrawlNativeCrawl(ctx context.Context, target scanTarget, ips []net.IP, maxPages int, authHeader, authValue string, timeout time.Duration) ([]webCrawlFinding, []string, error) {
	allow := map[string]bool{}
	for _, ip := range ips {
		allow[ip.String()] = true
	}
	start, err := url.Parse(target.arg)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrWebCrawlRejected, err)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	guardedDial := func(dctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(host)
		if ip == nil || !allow[ip.String()] {
			return nil, fmt.Errorf("web_crawl: refused to dial %s: outside the approved target", addr)
		}
		return dialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext:     guardedDial,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Hostname() != start.Hostname() {
				return fmt.Errorf("web_crawl: refused to follow redirect off %s", start.Hostname())
			}
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	limit := clampCount(maxPages, webCrawlNativeMaxPages, webCrawlNativeMaxPagesCap)
	visited := map[string]bool{}
	queue := []string{start.String()}
	var pages []string
	var missingHeaders = map[string][]string{}
	var insecureCookies []string

	for len(queue) > 0 && len(pages) < limit {
		next := queue[0]
		queue = queue[1:]
		if visited[next] {
			continue
		}
		visited[next] = true
		req, err := http.NewRequestWithContext(runCtx, http.MethodGet, next, nil)
		if err != nil {
			continue
		}
		if authHeader != "" {
			req.Header.Set(authHeader, authValue)
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		pages = append(pages, next)
		for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
			if resp.Header.Get(h) == "" {
				missingHeaders[h] = append(missingHeaders[h], next)
			}
		}
		if start.Scheme == "https" && resp.Header.Get("Strict-Transport-Security") == "" {
			missingHeaders["Strict-Transport-Security"] = append(missingHeaders["Strict-Transport-Security"], next)
		}
		for _, c := range resp.Cookies() {
			if (!c.Secure && start.Scheme == "https") || !c.HttpOnly {
				insecureCookies = append(insecureCookies, next+" ("+c.Name+")")
			}
		}
		ct := resp.Header.Get("Content-Type")
		if strings.Contains(ct, "text/html") {
			for _, link := range extractSameOriginLinks(io.LimitReader(resp.Body, webCrawlNativeBodyCap), next, start) {
				if !visited[link] {
					queue = append(queue, link)
				}
			}
		}
		resp.Body.Close()
	}

	var findings []webCrawlFinding
	headerCWE := map[string]string{
		"Content-Security-Policy":   "1021",
		"X-Frame-Options":           "1021",
		"X-Content-Type-Options":    "693",
		"Strict-Transport-Security": "319",
	}
	for h, urls := range missingHeaders {
		findings = append(findings, webCrawlFinding{
			Name: "Missing " + h + " header", RiskCode: 1, Confidence: "low",
			Desc: "The response did not set " + h + ".", CWE: headerCWE[h],
			URIs: urls, Count: len(urls),
		})
	}
	if len(insecureCookies) > 0 {
		findings = append(findings, webCrawlFinding{
			Name: "Cookie without Secure or HttpOnly", RiskCode: 2, Confidence: "medium",
			Desc: "A cookie was set without the Secure or HttpOnly flag.", CWE: "1004",
			URIs: insecureCookies, Count: len(insecureCookies),
		})
	}
	return findings, pages, nil
}

// extractSameOriginLinks reads body as HTML & returns absolute http(s) links
// sharing start's scheme and host. body is not closed here.
func extractSameOriginLinks(body interface{ Read([]byte) (int, error) }, base string, start *url.URL) []string {
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil
	}
	z := nethtml.NewTokenizer(body)
	var out []string
	seen := map[string]bool{}
	for {
		tt := z.Next()
		if tt == nethtml.ErrorToken {
			return out
		}
		if tt != nethtml.StartTagToken && tt != nethtml.SelfClosingTagToken {
			continue
		}
		tok := z.Token()
		if tok.Data != "a" && tok.Data != "form" {
			continue
		}
		attr := "href"
		if tok.Data == "form" {
			attr = "action"
		}
		for _, a := range tok.Attr {
			if a.Key != attr {
				continue
			}
			ref, err := baseURL.Parse(a.Val)
			if err != nil || (ref.Scheme != "http" && ref.Scheme != "https") {
				continue
			}
			if ref.Hostname() != start.Hostname() {
				continue
			}
			ref.Fragment = ""
			s := ref.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
}
