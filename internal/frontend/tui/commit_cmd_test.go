package tui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reasonix/internal/base/i18n"
)

func proposal(message string, sensitive bool) map[string]any {
	return map[string]any{"message": message, "fingerprint": "h:t",
		"files": []map[string]any{{"path": "a.go", "status": "M", "sensitive": sensitive}}}
}

var recorded = map[string]string{"hash": "0123456789abcdef", "subject": "feat: add a"}

func pickRow(t *testing.T, m *model, id string) {
	t.Helper()
	if m.quick == nil {
		t.Fatal("nothing is being asked")
	}
	for i, it := range m.quick.items {
		if it.ID == id {
			m.quick.sel = i
			run(m, press(m, "enter"))
			return
		}
	}
	t.Fatalf("no %q row in %+v", id, m.quick.items)
}

func TestCommitDraftsThenCommitsTheReviewedSet(t *testing.T) {
	m, k := queueModel(t, map[string]any{"POST /commit/propose": proposal("feat: add a", false), "POST /commit": recorded})
	queueSend(m, "/commit")
	if got := queueLastNotice(m); !strings.Contains(got, "M a.go") || !strings.Contains(got, "feat: add a") {
		t.Fatalf("review = %q", got)
	}
	if strings.Contains(k.seen(), "POST /commit {") {
		t.Fatal("committed before it was confirmed")
	}
	run(m, press(m, "enter"))
	if !strings.Contains(k.seen(), `POST /commit {"acknowledgeSecrets":false,"fingerprint":"h:t","message":"feat: add a"}`) {
		t.Fatalf("calls:\n%s", k.seen())
	}
	if got := queueLastNotice(m); !strings.Contains(got, "01234567 feat: add a") {
		t.Fatalf("result = %q", got)
	}
	if strings.Contains(k.seen(), "/submit") || strings.Contains(k.seen(), "/git/push") {
		t.Fatalf("a commit reached the conversation or the remote:\n%s", k.seen())
	}
}

// commitKernel answers the staged set and keeps the query, which says whether a
// model was asked for a message.
type commitKernel struct {
	queueKernel
	drafted bool
}

func (k *commitKernel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/commit/propose" && r.URL.Query().Get("draft") != "0" {
		k.drafted = true
	}
	k.queueKernel.ServeHTTP(w, r)
}

func TestCommitWithAMessageAsksNoModelAndNoQuestion(t *testing.T) {
	m, _ := queueModel(t, nil)
	k := &commitKernel{queueKernel: queueKernel{answers: map[string]any{"POST /commit/propose": proposal("", false), "POST /commit": recorded}}}
	srv := httptest.NewServer(k)
	t.Cleanup(srv.Close)
	m.client = &Client{HTTP: srv.Client(), Base: srv.URL}
	queueSend(m, "/commit fix: my own words")
	if k.drafted || m.quick != nil || !strings.Contains(k.seen(), `"message":"fix: my own words"`) {
		t.Fatalf("drafted=%v asked=%v calls:\n%s", k.drafted, m.quick != nil, k.seen())
	}
}

func TestCommitWithPossibleSecretsNeedsMoreThanEnter(t *testing.T) {
	for _, line := range []string{"/commit", "/commit chore: env"} {
		m, k := queueModel(t, map[string]any{"POST /commit/propose": proposal("chore: env", true), "POST /commit": recorded})
		queueSend(m, line)
		if m.quick == nil || !strings.Contains(queueLastNotice(m), "possible secrets: a.go") {
			t.Fatalf("%s: notice = %q", line, queueLastNotice(m))
		}
		run(m, press(m, "enter"))
		if strings.Contains(k.seen(), "POST /commit {") {
			t.Fatalf("%s: Enter alone committed a possible secret", line)
		}
		queueSend(m, line)
		pickRow(t, m, "commit")
		if !strings.Contains(k.seen(), `"acknowledgeSecrets":true`) {
			t.Fatalf("%s: calls:\n%s", line, k.seen())
		}
	}
}

func TestEditedMessageCommitsTheSetThatWasReviewed(t *testing.T) {
	m, k := queueModel(t, map[string]any{"POST /commit/propose": proposal("feat: add a", false), "POST /commit": recorded})
	queueSend(m, "/commit")
	pickRow(t, m, "edit")
	if got := m.composer.Value(); got != "/commit feat: add a" {
		t.Fatalf("composer = %q", got)
	}
	queueSend(m, "/commit feat: add a, edited")
	if n := strings.Count(k.seen(), "POST /commit/propose"); n != 1 {
		t.Fatalf("the set was read %d times; the edit lost what was reviewed", n)
	}
	if !strings.Contains(k.seen(), `"fingerprint":"h:t","message":"feat: add a, edited"`) {
		t.Fatalf("calls:\n%s", k.seen())
	}
}

// stagingKernel refuses a proposal until something is staged.
type stagingKernel struct {
	queueKernel
	staged bool
}

func (k *stagingKernel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/changes/stage":
		raw, _ := io.ReadAll(r.Body)
		var req struct{ Unstage bool }
		_ = json.Unmarshal(raw, &req)
		k.staged = !req.Unstage
		w.WriteHeader(http.StatusNoContent)
	case "/commit/propose":
		if !k.staged {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"commit.nothing_staged","error":"x"}`))
			return
		}
		k.queueKernel.ServeHTTP(w, r)
	default:
		k.queueKernel.ServeHTTP(w, r)
	}
}

func TestCancellingACommitUnstagesWhatItStaged(t *testing.T) {
	m, _ := queueModel(t, nil)
	k := &stagingKernel{queueKernel: queueKernel{answers: map[string]any{
		"POST /commit/propose": proposal("feat: add a", false),
		"GET /changes":         map[string]any{"changes": []map[string]string{{"path": "a.go"}}},
	}}}
	srv := httptest.NewServer(k)
	t.Cleanup(srv.Close)
	m.client = &Client{HTTP: srv.Client(), Base: srv.URL}
	for _, leave := range []func(){func() { run(m, press(m, "esc")) }, func() { pickRow(t, m, "cancel") }} {
		queueSend(m, "/commit")
		if m.quick == nil || k.staged {
			t.Fatal("staged without asking")
		}
		pickRow(t, m, "all")
		if !k.staged || m.quick == nil {
			t.Fatal("staging did not lead to the review")
		}
		leave()
		if k.staged || m.quick != nil {
			t.Fatal("a cancelled commit left its files staged")
		}
	}
}

func TestCommitWaitsForARunningTurn(t *testing.T) {
	m, k := queueModel(t, nil)
	m.tr.Running = true
	queueSend(m, "/commit")
	if queueLastNotice(m) != i18n.M.CommitBusy || strings.Contains(k.seen(), "/commit") {
		t.Fatalf("notice = %q, calls:\n%s", queueLastNotice(m), k.seen())
	}
}

func TestPushShowsWhereItGoesAndSendsThatPlan(t *testing.T) {
	m, k := queueModel(t, map[string]any{"GET /git/push": map[string]any{"remote": "origin", "branch": "feat/x",
		"upstreamBranch": "feat/x", "host": "github.com", "url": "https://github.com/o/r.git", "head": "abc", "ahead": 2}})
	queueSend(m, "/push")
	if m.quick == nil || !strings.Contains(m.quick.title, "github.com") || strings.Contains(k.seen(), "POST /git/push") {
		t.Fatalf("quick = %+v, calls:\n%s", m.quick, k.seen())
	}
	run(m, press(m, "enter"))
	if !strings.Contains(k.seen(), `"head":"abc"`) || !strings.Contains(queueLastNotice(m), "origin/feat/x") {
		t.Fatalf("notice = %q, calls:\n%s", queueLastNotice(m), k.seen())
	}
}

func TestFirstPushIsOfferedOnlyForAPlainBranchName(t *testing.T) {
	for branch, want := range map[string]string{"feat/x-1": "git push -u origin feat/x-1", "a;b": "", "$(id)": "", "-f": "", "": ""} {
		m, k := queueModel(t, nil)
		run(m, m.onPushFirst(pushFirstMsg{branch: branch}))
		if got := m.composer.Value(); got != want || m.shell != (want != "") {
			t.Errorf("%q: composer = %q, shell = %v", branch, got, m.shell)
		}
		if strings.Contains(k.seen(), "/submit") {
			t.Errorf("%q: ran without the person pressing Enter", branch)
		}
	}
}
