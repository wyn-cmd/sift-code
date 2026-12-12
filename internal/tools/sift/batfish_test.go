package sift

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
)

// bfStub is a Batfish v2 coordinator holding what the client sent it.
type bfStub struct {
	mu        sync.Mutex
	snapshots map[string][]string
	uploads   int
	questions map[string]map[string]any
	work      []map[string]any
	answerQS  []string
	deleted   []string
	answer    string
}

func newBFStub(t *testing.T) *bfStub {
	t.Helper()
	return &bfStub{snapshots: map[string][]string{}, questions: map[string]map[string]any{},
		answer: `{"status":"SUCCESS","answerElements":[{"metadata":{"columnMetadata":[{"name":"Node"},{"name":"Interface"},{"name":"Network"},{"name":"Next_Hops"}]},"rows":[{"Node":{"id":"node-r1","name":"r1"},"Interface":{"hostname":"r1","interface":"Gi0/0"},"Network":"10.0.0.0/24","Next_Hops":["10.0.0.2","10.0.0.3"]}]}]}`}
}

func (s *bfStub) templates(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, f := range []string{"routes", "compareFilters", "traceroute", "initIssues"} {
		b, err := os.ReadFile(filepath.Join("testdata", "batfish", f+".json"))
		if err != nil {
			t.Fatal(err)
		}
		out[strings.ToLower(f)] = string(b)
	}
	return out
}

func (s *bfStub) handler(t *testing.T) http.Handler {
	templates := s.templates(t)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Header.Get("X-Batfish-Apikey") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/v2")
		parts := strings.Split(strings.Trim(p, "/"), "/")
		body, _ := io.ReadAll(r.Body)
		switch {
		case p == "/version":
			_, _ = w.Write([]byte(`{"api_version":"2.4.0","batfish_version":"2026.08.27.3685"}`))
		case p == "/question_templates":
			_ = json.NewEncoder(w).Encode(templates)
		case p == "/networks/sift-code" && r.Method == http.MethodGet:
			w.WriteHeader(http.StatusOK)
		case len(parts) == 4 && parts[2] == "snapshots" && r.Method == http.MethodGet:
			if _, ok := s.snapshots[parts[3]]; !ok {
				w.WriteHeader(http.StatusNotFound)
			}
		case len(parts) == 4 && parts[2] == "snapshots" && r.Method == http.MethodPost:
			zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var names []string
			for _, f := range zr.File {
				names = append(names, f.Name)
			}
			s.snapshots[parts[3]] = names
			s.uploads++
		case len(parts) == 4 && parts[2] == "snapshots" && r.Method == http.MethodDelete:
			delete(s.snapshots, parts[3])
		case len(parts) == 4 && parts[2] == "questions" && r.Method == http.MethodPut:
			var q map[string]any
			_ = json.Unmarshal(body, &q)
			s.questions[parts[3]] = q
		case len(parts) == 4 && parts[2] == "questions" && r.Method == http.MethodDelete:
			s.deleted = append(s.deleted, parts[3])
		case len(parts) == 5 && parts[4] == "answer":
			s.answerQS = append(s.answerQS, r.URL.RawQuery)
			_, _ = w.Write([]byte(s.answer))
		case len(parts) == 3 && parts[2] == "work" && r.Method == http.MethodPost:
			var item map[string]any
			_ = json.Unmarshal(body, &item)
			s.work = append(s.work, item)
			w.WriteHeader(http.StatusCreated)
		case len(parts) == 4 && parts[2] == "work":
			_, _ = w.Write([]byte(`{"workstatuscode":"TERMINATEDNORMALLY","task":{}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

// serveOn starts h on 127.0.0.1:port, as the published container would.
func serveOn(t *testing.T, port int, h http.Handler) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
}

// fakeRuntime records every container CLI call and invokes onRun when the container starts.
type fakeRuntime struct {
	mu      sync.Mutex
	calls   [][]string
	managed string
	running string
	onRun   func()
}

func (f *fakeRuntime) run(_ context.Context, _ string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, args)
	f.mu.Unlock()
	switch args[0] {
	case "ps":
		return f.managed, nil
	case "container":
		return f.running, nil
	case "run":
		if f.onRun != nil {
			f.onRun()
		}
	}
	return "", nil
}

func (f *fakeRuntime) verbs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var v []string
	for _, c := range f.calls {
		v = append(v, c[0])
	}
	return v
}

func (f *fakeRuntime) runArgs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c[0] == "run" {
			return c
		}
	}
	return nil
}

type approverFunc func(tool.ContainerStartRequest) (bool, error)

func (f approverFunc) ApproveContainerStart(_ context.Context, req tool.ContainerStartRequest) (bool, error) {
	return f(req)
}

func batfishWorkspace(t *testing.T) string {
	t.Helper()
	root := testenv.TempDir(t)
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("after/r1.cfg", "hostname r1\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n")
	write("after/sub/r2.cfg", "hostname r2\n")
	write("after/.git/config", "[core]\n")
	write("after/.notes", "private\n")
	write("before/r1.cfg", "hostname r1\n")
	write("layout/configs/r1.cfg", "hostname r1\n")
	write("layout/hosts/h1.json", "{}\n")
	return root
}

func batfishTestTool(t *testing.T, root string, port int, rt *fakeRuntime) *batfishQueryTool {
	t.Helper()
	tl := newBatfishQueryTool(root, BatfishEndpoint{Port: port, Memory: "8g"})
	tl.host.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	tl.host.runCLI = rt.run
	tl.host.readyWait = 5 * time.Second
	tl.host.poll = 10 * time.Millisecond
	tl.host.client.poll = time.Millisecond
	return tl
}

func TestBatfishQueryUploadsOnceAndRendersTheAnswerTable(t *testing.T) {
	root := batfishWorkspace(t)
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "after", "leak.cfg")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	stub := newBFStub(t)
	port := freePort(t)
	serveOn(t, port, stub.handler(t))
	rt := &fakeRuntime{}
	tl := batfishTestTool(t, root, port, rt)

	out, err := tl.Execute(context.Background(), json.RawMessage(`{"question":"routes","config_dir":"after","parameters":{"nodes":"r1","protocols":"bgp"}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"batfish_query routes on after (2 files; 2 symlinks or hidden files skipped)", "1 rows", "r1\tr1[Gi0/0]\t10.0.0.0/24\t10.0.0.2, 10.0.0.3"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if len(rt.calls) != 0 {
		t.Fatalf("a running service still touched the container runtime: %v", rt.calls)
	}
	stub.mu.Lock()
	var files []string
	for _, f := range stub.snapshots {
		files = f
	}
	if len(stub.snapshots) != 1 || !slices.Equal(files, []string{"snapshot/configs/r1.cfg", "snapshot/configs/sub/r2.cfg"}) {
		t.Fatalf("uploaded snapshot = %v", stub.snapshots)
	}
	if len(stub.questions) != 1 || len(stub.deleted) != 1 {
		t.Fatalf("questions=%d deleted=%v", len(stub.questions), stub.deleted)
	}
	for _, q := range stub.questions {
		vars := q["instance"].(map[string]any)["variables"].(map[string]any)
		if vars["nodes"].(map[string]any)["value"] != "r1" || vars["protocols"].(map[string]any)["value"] != "bgp" {
			t.Fatalf("variables = %v", vars)
		}
	}
	last := stub.work[len(stub.work)-1]["requestParams"].(map[string]any)
	if _, diff := last["differential"]; diff || last["questionname"] == "" {
		t.Fatalf("answer work item = %v", last)
	}
	stub.mu.Unlock()

	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"question":"initIssues","config_dir":"after"}`)); err != nil {
		t.Fatal(err)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if stub.uploads != 1 {
		t.Fatalf("the same files were uploaded %d times", stub.uploads)
	}
}

func TestBatfishQueryComparesBeforeAndAfter(t *testing.T) {
	root := batfishWorkspace(t)
	stub := newBFStub(t)
	port := freePort(t)
	serveOn(t, port, stub.handler(t))
	tl := batfishTestTool(t, root, port, &fakeRuntime{})

	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"question":"compareFilters","config_dir":"after"}`)); !errors.Is(err, ErrBatfishRejected) {
		t.Fatalf("compareFilters without before_dir: %v", err)
	}
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"question":"compareFilters","config_dir":"after","before_dir":"before"}`)); err != nil {
		t.Fatal(err)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.snapshots) != 2 {
		t.Fatalf("snapshots = %v", stub.snapshots)
	}
	last := stub.work[len(stub.work)-1]["requestParams"].(map[string]any)
	if _, ok := last["differential"]; !ok || last["deltatestrig"] == "" || last["deltatestrig"] == last["testrig"] {
		t.Fatalf("differential work item = %v", last)
	}
	if qs := stub.answerQS[len(stub.answerQS)-1]; !strings.Contains(qs, "referenceSnapshot=sift-") {
		t.Fatalf("answer query = %q", qs)
	}
}

func TestBatfishQueryKeepsALaidOutSnapshotAsItIs(t *testing.T) {
	root := batfishWorkspace(t)
	snap, err := buildBatfishSnapshot(root, "layout")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(snap.zip), int64(len(snap.zip)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if !slices.Equal(names, []string{"snapshot/configs/r1.cfg", "snapshot/hosts/h1.json"}) {
		t.Fatalf("entries = %v", names)
	}
	again, _ := buildBatfishSnapshot(root, "layout")
	if again.name != snap.name || !bytes.Equal(again.zip, snap.zip) {
		t.Fatal("the same files gave a different snapshot")
	}
}

// Every refusal the host can make from the arguments alone lands before anything is started, so a bad call never reaches the approval prompt.
func TestBatfishQueryRefusesBadInputBeforeTheContainer(t *testing.T) {
	root := batfishWorkspace(t)
	outside := testenv.TempDir(t)
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	rt := &fakeRuntime{}
	tl := batfishTestTool(t, root, freePort(t), rt)
	asked := false
	ctx := tool.WithContainerStartApprover(context.Background(), approverFunc(func(tool.ContainerStartRequest) (bool, error) {
		asked = true
		return false, nil
	}))
	for _, tc := range []struct {
		args string
		want error
	}{
		{`{"question":"deleteSnapshot","config_dir":"after"}`, ErrBatfishRejected},
		{`{"question":"routes","config_dir":"../"}`, ErrPathOutsideWorkspace},
		{`{"question":"routes","config_dir":"escape"}`, ErrPathOutsideWorkspace},
		{`{"question":"routes","config_dir":"missing"}`, ErrBatfishSnapshot},
		{`{"question":"routes","config_dir":"after","before_dir":"/etc"}`, ErrPathOutsideWorkspace},
		{`{"question":"routes","config_dir":"after","parameters":{"nodes":"` + strings.Repeat("a", 5000) + `"}}`, ErrBatfishRejected},
	} {
		if _, err := tl.Execute(ctx, json.RawMessage(tc.args)); !errors.Is(err, tc.want) {
			t.Errorf("%.80s: err = %v, want %v", tc.args, err, tc.want)
		}
	}
	if asked || len(rt.calls) != 0 {
		t.Fatalf("a refused call reached the container: asked=%v calls=%v", asked, rt.calls)
	}
}

func TestBatfishQueryRefusesUndeclaredQuestionParameters(t *testing.T) {
	root := batfishWorkspace(t)
	stub := newBFStub(t)
	port := freePort(t)
	serveOn(t, port, stub.handler(t))
	tl := batfishTestTool(t, root, port, &fakeRuntime{})
	for _, args := range []string{
		`{"question":"routes","config_dir":"after","parameters":{"assertion":{"type":"countequals"}}}`,
		`{"question":"traceroute","config_dir":"after","parameters":{"startLocation":"r1"}}`,
	} {
		if _, err := tl.Execute(context.Background(), json.RawMessage(args)); !errors.Is(err, ErrBatfishRejected) {
			t.Errorf("%s: err = %v", args, err)
		}
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.questions) != 0 {
		t.Fatalf("a refused question was uploaded: %v", stub.questions)
	}
}

func TestBatfishContainerStartsOnlyWithAPersonsApproval(t *testing.T) {
	root := batfishWorkspace(t)
	call := json.RawMessage(`{"question":"initIssues","config_dir":"after"}`)

	t.Run("no approver", func(t *testing.T) {
		rt := &fakeRuntime{}
		tl := batfishTestTool(t, root, freePort(t), rt)
		if _, err := tl.Execute(context.Background(), call); !errors.Is(err, ErrBatfishApprovalRequired) {
			t.Fatalf("err = %v", err)
		}
		if slices.Contains(rt.verbs(), "run") {
			t.Fatalf("started without an approver: %v", rt.calls)
		}
	})
	t.Run("declined", func(t *testing.T) {
		rt := &fakeRuntime{}
		tl := batfishTestTool(t, root, freePort(t), rt)
		ctx := tool.WithContainerStartApprover(context.Background(), approverFunc(func(tool.ContainerStartRequest) (bool, error) { return false, nil }))
		if _, err := tl.Execute(ctx, call); !errors.Is(err, ErrBatfishStartDenied) {
			t.Fatalf("err = %v", err)
		}
		if slices.Contains(rt.verbs(), "run") {
			t.Fatalf("started after a refusal: %v", rt.calls)
		}
	})
	t.Run("approved", func(t *testing.T) {
		stub := newBFStub(t)
		port := freePort(t)
		rt := &fakeRuntime{}
		rt.onRun = func() { serveOn(t, port, stub.handler(t)) }
		tl := batfishTestTool(t, root, port, rt)
		var seen tool.ContainerStartRequest
		ctx := tool.WithContainerStartApprover(context.Background(), approverFunc(func(req tool.ContainerStartRequest) (bool, error) {
			seen = req
			return true, nil
		}))
		if _, err := tl.Execute(ctx, call); err != nil {
			t.Fatal(err)
		}
		addr := "127.0.0.1:" + strconv.Itoa(port)
		if seen.Runtime != "podman" || seen.Address != addr || seen.Memory != "8g" || !strings.Contains(seen.Image, BatfishImage) {
			t.Fatalf("approval card = %+v", seen)
		}
		args := strings.Join(rt.runArgs(), " ")
		for _, want := range []string{"--publish " + addr + ":9996", "--label io.sift-code.managed=batfish", "--cap-drop ALL", "--security-opt no-new-privileges", "--memory 8g", "--rm", BatfishImage} {
			if !strings.Contains(args, want) {
				t.Fatalf("run args lack %q: %s", want, args)
			}
		}
		if strings.Contains(args, "--volume") || strings.Contains(args, "-v ") || strings.Contains(args, "--mount") {
			t.Fatalf("run mounts a host path: %s", args)
		}
	})
	t.Run("already starting", func(t *testing.T) {
		stub := newBFStub(t)
		port := freePort(t)
		rt := &fakeRuntime{managed: "abc123\n", running: "true\n"}
		tl := batfishTestTool(t, root, port, rt)
		go func() {
			time.Sleep(50 * time.Millisecond)
			serveOn(t, port, stub.handler(t))
		}()
		if _, err := tl.Execute(context.Background(), call); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(rt.verbs(), "run") {
			t.Fatalf("started a second container: %v", rt.calls)
		}
	})
}

func TestBatfishHostRefusesBadSettingsAndMissingRuntime(t *testing.T) {
	for _, ep := range []BatfishEndpoint{{Port: 9996, Memory: "8g; rm -rf /"}, {Port: 0, Memory: "8g"}, {Port: 9996, Memory: "8g", Runtime: "nerdctl"}} {
		h := newBatfishHost(ep)
		h.client = newBatfishClient("http://127.0.0.1:" + strconv.Itoa(freePort(t)))
		if err := h.ensure(context.Background()); !errors.Is(err, ErrBatfishConfig) {
			t.Errorf("%+v: err = %v", ep, err)
		}
	}
	h := newBatfishHost(BatfishEndpoint{Port: freePort(t), Memory: "8g"})
	h.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if err := h.ensure(context.Background()); !errors.Is(err, ErrBatfishNoRuntime) {
		t.Fatalf("err = %v", err)
	}
}

func TestStopBatfishRemovesOnlyLabelledContainers(t *testing.T) {
	rt := &fakeRuntime{managed: "abc\ndef\n"}
	h := newBatfishHost(BatfishEndpoint{Port: 9996, Memory: "8g"})
	h.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	h.runCLI = rt.run
	n, err := h.Stop(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got := strings.Join(rt.calls[0], " "); got != "ps --all --quiet --filter label=io.sift-code.managed=batfish" {
		t.Fatalf("listing = %q", got)
	}
	if got := strings.Join(rt.calls[1], " "); got != "rm -f abc def" {
		t.Fatalf("removal = %q", got)
	}
}

func TestBatfishAnswerFailureCarriesItsIdentity(t *testing.T) {
	if _, _, err := batfishTable([]byte(`{"status":"FAILURE","answerElements":[{"answer":["NullPointerException"]}]}`)); !errors.Is(err, ErrBatfishQuestion) {
		t.Fatalf("err = %v", err)
	}
	cols, rows, err := batfishTable([]byte(`{"status":"SUCCESS","answerElements":[{"metadata":{"columnMetadata":[{"name":"A"}]},"rows":[{"A":{"x":1,"y":[2]}}]}]}`))
	if err != nil || len(cols) != 1 || rows[0][0] != `{"x":1,"y":[2]}` {
		t.Fatalf("cols=%v rows=%v err=%v", cols, rows, err)
	}
}
