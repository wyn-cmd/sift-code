package sift

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type suzieqStub struct {
	mu    sync.Mutex
	paths []string
	keys  []string
	meth  []string
}

func (s *suzieqStub) server(t *testing.T, tlsServer bool, handle func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.paths = append(s.paths, r.URL.RequestURI())
		s.keys = append(s.keys, r.Header.Get("access_token"))
		s.meth = append(s.meth, r.Method)
		s.mu.Unlock()
		handle(w, r)
	})
	srv := httptest.NewUnstartedServer(h)
	if tlsServer {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv
}

func suzieqTool(url string, verify bool, env map[string]string) *suzieqQueryTool {
	return newSuzieQQueryTool(SuzieQEndpoint{URL: url, KeyEnv: "SQ_KEY", VerifyTLS: verify, Key: func() (string, bool) {
		v, ok := env["SQ_KEY"]
		return v, ok
	}})
}

const bgpRows = `[
 {"namespace":"dc1","hostname":"leaf01","vrf":"default","peer":"swp1","state":"NotEstd","afiSafi":["ipv4 unicast","l2vpn evpn"],"timestamp":1765500000000},
 {"namespace":"dc1","hostname":"leaf02","vrf":"default","peer":"swp2","state":"Established","afiSafi":["ipv4 unicast"],"timestamp":1765500000000}
]`

func TestSuzieQQueryGetsWithHeaderKeyAndRendersRows(t *testing.T) {
	stub := &suzieqStub{}
	srv := stub.server(t, true, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(bgpRows)) })
	tl := suzieqTool(srv.URL+"/", false, map[string]string{"SQ_KEY": "k3y"})
	out, err := tl.Execute(context.Background(), json.RawMessage(`{"table":"bgp","filters":{"hostname":["leaf01","leaf02"],"state":"NotEstd","columns":["hostname","peer","state","afiSafi"]},"max_rows":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if stub.meth[0] != http.MethodGet || stub.keys[0] != "k3y" {
		t.Errorf("request method=%s key=%q", stub.meth[0], stub.keys[0])
	}
	want := "/api/v2/bgp/show?columns=hostname&columns=peer&columns=state&columns=afiSafi&hostname=leaf01&hostname=leaf02&state=NotEstd"
	if stub.paths[0] != want {
		t.Errorf("request URI = %s\nwant          %s", stub.paths[0], want)
	}
	if strings.Contains(stub.paths[0], "k3y") {
		t.Error("API key travelled in the URL")
	}
	for _, s := range []string{"suzieq_query bgp show: 1 rows (more rows exist; capped at max_rows=1)", "leaf01\tdefault\tswp1\tNotEstd\t[\"ipv4 unicast\",\"l2vpn evpn\"]"} {
		if !strings.Contains(out, s) {
			t.Errorf("output missing %q:\n%s", s, out)
		}
	}
}

func TestSuzieQQueryVerifiesTLSByDefault(t *testing.T) {
	stub := &suzieqStub{}
	srv := stub.server(t, true, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("[]")) })
	_, err := suzieqTool(srv.URL, true, map[string]string{"SQ_KEY": "k"}).Execute(context.Background(), json.RawMessage(`{"table":"device"}`))
	if !errors.Is(err, ErrSuzieQUnavailable) {
		t.Fatalf("self-signed server with verify_tls on: got %v", err)
	}
}

func TestSuzieQQueryRefusesBeforeAnyRequest(t *testing.T) {
	stub := &suzieqStub{}
	srv := stub.server(t, false, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("[]")) })
	env := map[string]string{"SQ_KEY": "k"}
	cases := []struct {
		args string
		url  string
		want error
	}{
		{`{"table":"bgp"}`, "", ErrSuzieQNotConfigured},
		{`{"table":"bgp"}`, "file:///etc/passwd", ErrSuzieQNotConfigured},
		{`{"table":"users"}`, srv.URL, ErrSuzieQRejected},
		{`{"table":"device","verb":"assert"}`, srv.URL, ErrSuzieQRejected},
		{`{"table":"network","verb":"show"}`, srv.URL, ErrSuzieQRejected},
		{`{"table":"bgp","verb":"delete"}`, srv.URL, ErrSuzieQRejected},
		{`{"table":"bgp","filters":{"access_token":"x"}}`, srv.URL, ErrSuzieQRejected},
		{`{"table":"bgp","filters":{"a&b":"x"}}`, srv.URL, ErrSuzieQRejected},
		{`{"table":"bgp","filters":{"hostname":{"$ne":1}}}`, srv.URL, ErrSuzieQRejected},
		{`{"table":"bgp","filters":{"hostname":[]}}`, srv.URL, ErrSuzieQRejected},
	}
	for _, c := range cases {
		if _, err := suzieqTool(c.url, true, env).Execute(context.Background(), json.RawMessage(c.args)); !errors.Is(err, c.want) {
			t.Errorf("%s at %q: got %v, want %v", c.args, c.url, err, c.want)
		}
	}
	if _, err := suzieqTool(srv.URL, true, nil).Execute(context.Background(), json.RawMessage(`{"table":"bgp"}`)); !errors.Is(err, ErrSuzieQKeyMissing) {
		t.Errorf("missing key: %v", err)
	}
	if len(stub.paths) != 0 {
		t.Errorf("refused requests reached the server: %v", stub.paths)
	}
	ok, err := suzieqTool(srv.URL, true, env).requestURL("route", "lpm", map[string]json.RawMessage{"address": json.RawMessage(`"10.0.0.1"`), "count": json.RawMessage(`5`), "reverse": json.RawMessage(`true`)})
	if err != nil || !strings.HasSuffix(ok, "/api/v2/route/lpm?address=10.0.0.1&count=5&reverse=true") {
		t.Errorf("route lpm url = %q, %v", ok, err)
	}
}

func TestSuzieQQueryFailureCausesCarryIdentity(t *testing.T) {
	env := map[string]string{"SQ_KEY": "s3cr3t-key"}
	cases := []struct {
		status int
		body   string
		want   error
		text   string
	}{
		{401, `{"detail":"Invalid API Key"}`, ErrSuzieQUnauthorized, "HTTP 401"},
		{422, `{"detail":[{"msg":"value is not a valid enumeration member"}]}`, ErrSuzieQRequest, "valid enumeration"},
		{405, `{"detail":"Unsupported output format"}`, ErrSuzieQRequest, "Unsupported"},
		{500, "boom", ErrSuzieQUnavailable, "boom"},
		{302, "", ErrSuzieQUnavailable, "redirect refused"},
		{200, `[{"error":"ERROR: invalid columns ['nope']"}]`, ErrSuzieQRequest, "invalid columns"},
		{200, `not json`, ErrSuzieQUnavailable, "unparsable"},
	}
	for _, c := range cases {
		stub := &suzieqStub{}
		srv := stub.server(t, false, func(w http.ResponseWriter, r *http.Request) {
			if c.status == 302 {
				w.Header().Set("Location", "https://elsewhere.example/steal")
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		})
		_, err := suzieqTool(srv.URL, true, env).Execute(context.Background(), json.RawMessage(`{"table":"interface","verb":"assert"}`))
		if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("HTTP %d %s: got %v, want %v containing %q", c.status, c.body, err, c.want, c.text)
		}
		if err != nil && strings.Contains(err.Error(), "s3cr3t-key") {
			t.Errorf("error leaked the API key: %v", err)
		}
		if len(stub.paths) != 1 {
			t.Errorf("HTTP %d: %d requests, want exactly 1 (redirects are not followed)", c.status, len(stub.paths))
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if _, err := suzieqTool(srv.URL, true, env).Execute(context.Background(), json.RawMessage(`{"table":"device"}`)); !errors.Is(err, ErrSuzieQUnavailable) {
		t.Errorf("closed server: %v", err)
	}
}

func TestSuzieQSummarizeObjectRendersOneRowPerNamespace(t *testing.T) {
	body := []byte(`{"eos":{"deviceCnt":14,"vendorCnt":{"Arista":8},"upTimeStat":[1,2,3]},"nxos":{"deviceCnt":4},"empty":{}}`)
	cols, rows, err := parseJSONRows(suzieqSummaryRows(body))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cols, ",") != "namespace,deviceCnt,vendorCnt,upTimeStat" || len(rows) != 3 {
		t.Fatalf("cols=%v rows=%v", cols, rows)
	}
	if rows[0][0] != "eos" || rows[0][1] != "14" || rows[0][2] != `{"Arista":8}` || rows[1][0] != "nxos" || rows[2][0] != "empty" {
		t.Errorf("rows = %v", rows)
	}
	for _, passthrough := range []string{`[{"a":1}]`, `{"error":"bad"}`, `{}`} {
		if got := string(suzieqSummaryRows([]byte(passthrough))); got != passthrough {
			t.Errorf("%s rewritten to %s", passthrough, got)
		}
	}
}
