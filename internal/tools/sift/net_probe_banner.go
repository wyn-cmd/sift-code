package sift

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func bannerService(service string, port int) string {
	mode := strings.ToLower(strings.TrimSpace(service))
	switch mode {
	case "raw", "smtp", "http":
		return mode
	case "", "auto":
	default:
		return "raw"
	}
	switch port {
	case 25, 587, 2525:
		return "smtp"
	case 80, 8000, 8008, 8080, 8081, 8888:
		return "http"
	}
	return "raw"
}

func (t *netProbeTool) bannerDial(ctx context.Context, ip net.IP, port int, pace *pacer) (net.Conn, error) {
	if err := pace.wait(ctx); err != nil {
		return nil, err
	}
	conn, err := t.dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(6 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	return conn, nil
}

func (t *netProbeTool) bannerCheck(ctx context.Context, host string, ip net.IP, port int, service string, pace *pacer) (string, error) {
	if ip == nil {
		return "", fmt.Errorf("net_probe: %w: no resolved address", ErrScanRejected)
	}
	mode := bannerService(service, port)
	if mode == "http" {
		return t.bannerHTTP(ctx, host, ip, port, pace)
	}
	conn, err := t.bannerDial(ctx, ip, port, pace)
	if err != nil {
		return "", fmt.Errorf("%s:%d: %w", host, port, err)
	}
	defer conn.Close()
	br := bufio.NewReader(io.LimitReader(conn, 16<<10))
	var b strings.Builder
	if mode == "raw" {
		line, _ := br.ReadString('\n')
		if strings.HasPrefix(strings.TrimSpace(line), "220") {
			mode = "smtp"
		} else {
			fmt.Fprintf(&b, "banner %s:%d (%s) service=raw\n", host, port, ip)
			if strings.TrimSpace(line) == "" {
				// A silent service may send the banner after a client newline.
				_, _ = conn.Write([]byte("\r\n"))
				line, _ = br.ReadString('\n')
			}
			if strings.TrimSpace(line) == "" {
				b.WriteString("no banner within timeout\n")
			} else {
				b.WriteString("banner: " + bannerText(line) + "\n")
			}
			return b.String(), nil
		}
		bannerSMTP(&b, host, port, ip, mode, conn, br, line)
		return b.String(), nil
	}
	bannerSMTP(&b, host, port, ip, mode, conn, br, "")
	return b.String(), nil
}

func bannerSMTP(b *strings.Builder, host string, port int, ip net.IP, mode string, conn net.Conn, br *bufio.Reader, firstLine string) {
	fmt.Fprintf(b, "banner %s:%d (%s) service=smtp\n", host, port, ip)
	greeting := firstLine
	if strings.TrimSpace(greeting) == "" {
		greeting, _ = br.ReadString('\n')
	}
	if strings.TrimSpace(greeting) == "" {
		b.WriteString("no SMTP greeting within timeout\n")
		return
	}
	b.WriteString("greeting: " + bannerText(greeting) + "\n")
	if !strings.HasPrefix(strings.TrimSpace(greeting), "220") {
		return
	}
	_, _ = conn.Write([]byte("EHLO sift.local\r\n"))
	var caps []string
	for i := 0; i < 64; i++ {
		line, err := br.ReadString('\n')
		if strings.TrimSpace(line) != "" {
			caps = append(caps, bannerText(line))
		}
		if err != nil || (strings.HasPrefix(line, "250 ") || !strings.HasPrefix(line, "250")) {
			break
		}
	}
	for _, line := range caps {
		b.WriteString("  " + line + "\n")
	}
	joined := strings.ToUpper(strings.Join(caps, "\n"))
	if strings.Contains(joined, "STARTTLS") {
		b.WriteString("STARTTLS: offered\n")
	} else {
		b.WriteString("STARTTLS: not offered\n")
	}
	if strings.Contains(joined, "AUTH") {
		var mechs []string
		for _, line := range caps {
			up := strings.ToUpper(line)
			if idx := strings.Index(up, "AUTH"); idx >= 0 {
				mechs = append(mechs, strings.TrimSpace(line[idx+4:]))
			}
		}
		if len(mechs) > 0 {
			b.WriteString("AUTH: " + oneLine(strings.Join(mechs, " "), 160) + "\n")
		} else {
			b.WriteString("AUTH: offered\n")
		}
	} else {
		b.WriteString("AUTH: not offered\n")
	}
}

func (t *netProbeTool) bannerHTTP(ctx context.Context, host string, ip net.IP, port int, pace *pacer) (string, error) {
	origin := "https://sift-probe.invalid"
	hostHeader := host
	if port != 80 && port != 443 {
		hostHeader = net.JoinHostPort(host, strconv.Itoa(port))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "banner %s:%d (%s) service=http\n", host, port, ip)
	getStatus, getHeaders, err := t.bannerHTTPRequest(ctx, ip, port, http.MethodGet, "/", hostHeader, origin, pace)
	if err != nil {
		return "", fmt.Errorf("%s:%d: %w", host, port, err)
	}
	loc := getHeaders.Get("Location")
	fmt.Fprintf(&b, "GET / -> %d server=%s location=%s\n", getStatus, bannerHeader(getHeaders.Get("Server")), bannerHeader(loc))
	if getStatus >= 300 && getStatus < 400 && loc != "" {
		fmt.Fprintf(&b, "finding: redirects to %s\n", bannerHeader(loc))
	}
	if finding := bannerCORS(getHeaders, origin); finding != "" {
		fmt.Fprintf(&b, "finding: GET %s\n", finding)
	}
	optStatus, optHeaders, err := t.bannerHTTPRequest(ctx, ip, port, http.MethodOptions, "/", hostHeader, origin, pace)
	if err != nil {
		return "", fmt.Errorf("%s:%d: %w", host, port, err)
	}
	fmt.Fprintf(&b, "OPTIONS / -> %d allow=%s server=%s\n", optStatus, bannerHeader(optHeaders.Get("Allow")), bannerHeader(optHeaders.Get("Server")))
	if finding := bannerCORS(optHeaders, origin); finding != "" {
		fmt.Fprintf(&b, "finding: %s\n", finding)
	}
	return b.String(), nil
}

func (t *netProbeTool) bannerHTTPRequest(ctx context.Context, ip net.IP, port int, method, path, hostHeader, origin string, pace *pacer) (int, http.Header, error) {
	conn, err := t.bannerDial(ctx, ip, port, pace)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: sift-netprobe/1.0\r\nAccept: */*\r\nOrigin: %s\r\nConnection: close\r\n\r\n", method, path, hostHeader, origin)
	if _, err := conn.Write([]byte(req)); err != nil {
		return 0, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, resp.Header, nil
}

func bannerCORS(h http.Header, origin string) string {
	acao := strings.TrimSpace(h.Get("Access-Control-Allow-Origin"))
	if acao == "" {
		return ""
	}
	creds := strings.EqualFold(strings.TrimSpace(h.Get("Access-Control-Allow-Credentials")), "true")
	switch {
	case acao == "*":
		return "Access-Control-Allow-Origin=* (any origin allowed)"
	case acao == origin:
		if creds {
			return "Access-Control-Allow-Origin reflects arbitrary Origin " + origin + " with credentials"
		}
		return "Access-Control-Allow-Origin reflects arbitrary Origin " + origin
	}
	return "Access-Control-Allow-Origin=" + bannerHeader(acao)
}

func bannerText(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return oneLine(s, 240)
}

func bannerHeader(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return bannerText(s)
}
