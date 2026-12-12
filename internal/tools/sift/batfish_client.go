package sift

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrBatfishUnavailable means the service stopped answering or returned an error the host cannot attribute to the request.
	ErrBatfishUnavailable = errors.New("Batfish service unavailable")
	// ErrBatfishQuestion means Batfish ran the question and reported a failure.
	ErrBatfishQuestion = errors.New("Batfish could not answer the question")
	// ErrBatfishTimeout means the host deadline expired while Batfish was still working.
	ErrBatfishTimeout = errors.New("Batfish did not finish in time")
)

const (
	batfishNetwork = "sift-code"
	// batfishAPIKey is the default key because the stock service authorises every key.
	batfishAPIKey  = "00000000000000000000000000000000"
	batfishMaxBody = 32 << 20
)

// batfishClient speaks the Batfish v2 coordinator API on loopback.
type batfishClient struct {
	base      string
	http      *http.Client
	templates map[string]json.RawMessage
	mu        sync.Mutex
	poll      time.Duration
}

func newBatfishClient(base string) *batfishClient {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &batfishClient{
		base: strings.TrimRight(base, "/") + "/v2",
		http: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		poll: 200 * time.Millisecond,
	}
}

func (c *batfishClient) do(ctx context.Context, method, path string, query url.Values, body []byte, contentType string) (int, []byte, error) {
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrBatfishUnavailable, err)
	}
	req.Header.Set("X-Batfish-Apikey", batfishAPIKey)
	req.Header.Set("X-Batfish-Version", "sift-code")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		return 0, nil, fmt.Errorf("%w: %w", ErrBatfishUnavailable, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, batfishMaxBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: reading %s: %w", ErrBatfishUnavailable, path, err)
	}
	if len(data) > batfishMaxBody {
		return 0, nil, fmt.Errorf("%w: answer exceeded 32MB; narrow the question with parameters", ErrBatfishQuestion)
	}
	return resp.StatusCode, data, nil
}

// expect runs a request and maps any status outside ok to ErrBatfishUnavailable with the server's reason.
func (c *batfishClient) expect(ctx context.Context, method, path string, query url.Values, body []byte, contentType string, ok ...int) ([]byte, error) {
	status, data, err := c.do(ctx, method, path, query, body, contentType)
	if err != nil {
		return nil, err
	}
	if slices.Contains(ok, status) {
		return data, nil
	}
	return nil, fmt.Errorf("%w: %s %s answered HTTP %d: %s", ErrBatfishUnavailable, method, path, status, stderrTail(string(data)))
}

// ready reports whether a Batfish coordinator answers its version endpoint.
func (c *batfishClient) ready(ctx context.Context) bool {
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	status, data, err := c.do(probe, http.MethodGet, "/version", nil, nil, "")
	if err != nil || status != http.StatusOK {
		return false
	}
	var versions map[string]any
	return json.Unmarshal(data, &versions) == nil && len(versions) > 0
}

func (c *batfishClient) ensureNetwork(ctx context.Context) error {
	status, _, err := c.do(ctx, http.MethodGet, "/networks/"+batfishNetwork, nil, nil, "")
	if err != nil || status == http.StatusOK {
		return err
	}
	_, err = c.expect(ctx, http.MethodPost, "/networks", url.Values{"name": {batfishNetwork}}, nil, "", http.StatusCreated, http.StatusOK)
	return err
}

// ensureSnapshot uploads and parses snap once, using a content-addressed name so a second upload of the same files is unnecessary.
func (c *batfishClient) ensureSnapshot(ctx context.Context, snap batfishSnapshot) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	path := "/networks/" + batfishNetwork + "/snapshots/" + snap.name
	status, _, err := c.do(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil || status == http.StatusOK {
		return err
	}
	if _, err := c.expect(ctx, http.MethodPost, path, nil, snap.zip, "application/octet-stream", http.StatusOK, http.StatusCreated, http.StatusNoContent); err != nil {
		return err
	}
	params := map[string]string{"testrig": snap.name, "si": "", "sv": "", "initinfo": ""}
	if err := c.runWork(ctx, snap.name, params); err != nil {
		_, _, _ = c.do(context.WithoutCancel(ctx), http.MethodDelete, path, nil, nil, "")
		return fmt.Errorf("parsing snapshot %s: %w", snap.dir, err)
	}
	return nil
}

func (c *batfishClient) template(ctx context.Context, name string) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.templates == nil {
		data, err := c.expect(ctx, http.MethodGet, "/question_templates", nil, nil, "", http.StatusOK)
		if err != nil {
			return nil, err
		}
		var raw map[string]string
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("%w: unreadable question templates: %w", ErrBatfishUnavailable, err)
		}
		c.templates = map[string]json.RawMessage{}
		for _, body := range raw {
			var head struct {
				Instance struct {
					InstanceName string `json:"instanceName"`
				} `json:"instance"`
			}
			if json.Unmarshal([]byte(body), &head) == nil && head.Instance.InstanceName != "" {
				c.templates[head.Instance.InstanceName] = json.RawMessage(body)
			}
		}
	}
	t, ok := c.templates[name]
	if !ok {
		return nil, fmt.Errorf("%w: this Batfish build has no %s question", ErrBatfishQuestion, name)
	}
	return t, nil
}

// answer uploads question, runs it against snapshot (and reference when set) and returns the answer JSON.
func (c *batfishClient) answer(ctx context.Context, name string, question []byte, snapshot, reference string) ([]byte, error) {
	qpath := "/networks/" + batfishNetwork + "/questions/" + name
	if _, err := c.expect(ctx, http.MethodPut, qpath, nil, question, "application/octet-stream", http.StatusOK, http.StatusNoContent); err != nil {
		return nil, err
	}
	defer func() { _, _, _ = c.do(context.WithoutCancel(ctx), http.MethodDelete, qpath, nil, nil, "") }()
	params := map[string]string{"answer": "", "questionname": name, "testrig": snapshot}
	if reference != "" {
		params["deltatestrig"] = reference
		params["differential"] = ""
	}
	if err := c.runWork(ctx, snapshot, params); err != nil {
		return nil, err
	}
	q := url.Values{"snapshot": {snapshot}}
	if reference != "" {
		q.Set("referenceSnapshot", reference)
	}
	return c.expect(ctx, http.MethodGet, qpath+"/answer", q, nil, "", http.StatusOK)
}

var batfishTerminal = map[string]bool{
	"ASSIGNMENTERROR": true, "REQUEUEFAILURE": true, "TERMINATEDABNORMALLY": true,
	"TERMINATEDBYUSER": true, "TERMINATEDNORMALLY": true,
}

// runWork queues one work item and polls it until Batfish reports a terminal status.
func (c *batfishClient) runWork(ctx context.Context, snapshot string, params map[string]string) error {
	id, err := newUUID()
	if err != nil {
		return err
	}
	item, _ := json.Marshal(map[string]any{"containerName": batfishNetwork, "id": id, "testrigName": snapshot, "requestParams": params})
	if _, err := c.expect(ctx, http.MethodPost, "/networks/"+batfishNetwork+"/work", nil, item, "application/json", http.StatusCreated, http.StatusOK); err != nil {
		return err
	}
	wait := c.poll
	for {
		data, err := c.expect(ctx, http.MethodGet, "/networks/"+batfishNetwork+"/work/"+id, nil, nil, "", http.StatusOK)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return ErrBatfishTimeout
			}
			return err
		}
		var st struct {
			Code string `json:"workstatuscode"`
		}
		if err := json.Unmarshal(data, &st); err != nil {
			return fmt.Errorf("%w: unreadable work status: %w", ErrBatfishUnavailable, err)
		}
		if batfishTerminal[st.Code] {
			if st.Code == "TERMINATEDNORMALLY" {
				return nil
			}
			_, worklog, _ := c.do(ctx, http.MethodGet, "/networks/"+batfishNetwork+"/snapshots/"+snapshot+"/worklog/"+id, nil, nil, "")
			return fmt.Errorf("%w: work ended %s: %s", ErrBatfishQuestion, st.Code, stderrTail(string(worklog)))
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return ErrBatfishTimeout
			}
			return ctx.Err()
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Second)
	}
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}
