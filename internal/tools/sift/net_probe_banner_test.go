package sift

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNetProbeBannerReadsSSH(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = fmt.Fprint(c, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n")
	}()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	out, err := runProbe(t, probeTool(t, "127.0.0.1"), `{"check":"banner","target":"127.0.0.1","port":`+p+`}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"banner 127.0.0.1:" + p, "SSH-2.0-OpenSSH_9.6p1"} {
		if !strings.Contains(out, want) {
			t.Errorf("banner output lacks %q:\n%s", want, out)
		}
	}
}

func TestNetProbeBannerSMTPReportsStartTLSAuth(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = fmt.Fprint(c, "220 mail.example ESMTP ready\r\n")
		br := bufio.NewReader(c)
		line, _ := br.ReadString('\n')
		if strings.HasPrefix(line, "EHLO") {
			_, _ = fmt.Fprint(c, "250-mail.example\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n")
		}
	}()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	out, err := runProbe(t, probeTool(t, "127.0.0.1"), `{"check":"banner","target":"127.0.0.1","port":`+p+`,`+"\"service\":\"smtp\"}")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"220 mail.example", "STARTTLS", "offered", "AUTH", "PLAIN", "LOGIN"} {
		if !strings.Contains(out, want) {
			t.Errorf("SMTP banner output lacks %q:\n%s", want, out)
		}
	}
}

func TestNetProbeBannerHTTPOptionsCORSAndRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "DemoServer/1")
		w.Header().Set("Access-Control-Allow-Origin", "https://sift-probe.invalid")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT")
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	out, err := runProbe(t, probeTool(t, "127.0.0.1"), `{"check":"banner","target":"127.0.0.1","port":`+p+`,"service":"http"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DemoServer/1", "location=/login", "Allow", "GET, OPTIONS", "Access-Control-Allow-Origin", "reflects", "sift-probe.invalid"} {
		if !strings.Contains(out, want) {
			t.Errorf("HTTP banner output lacks %q:\n%s", want, out)
		}
	}
}
