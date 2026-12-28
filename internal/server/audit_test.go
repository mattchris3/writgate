package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/openapi"
	"github.com/mattchris3/writgate/internal/policy"
	"github.com/mattchris3/writgate/internal/recovery"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

const apiKey = "sk_test_upstream_key"

// audited is a writgate server with an audit log, in front of a fake API.
type audited struct {
	log     *audit.Log
	session *mcp.ClientSession
	srv     *mcp.Server
	server  *httptest.Server // the fake API
	path    string           // the audit log file
	tools   []*tools.Tool
	client  *upstream.Client
	api     func(w http.ResponseWriter, r *http.Request)
	mu      sync.Mutex
	seen    []string // "METHOD url body" of each request the API received
}

type auditOpts struct {
	spec       string
	sink       func(audit.Sink) audit.Sink // wraps the file sink, to inject failures
	opts       audit.Options
	unresolved []audit.Record
	found      []audit.Found
	spent      []audit.Record
	path       string // an existing log to go on with
	settle     time.Duration
	perMinute  int
	notice     time.Duration
	stop       context.Context
	approvals  *Approvals
	past       []audit.Approval
	logs       io.Writer // what writgate says about itself
}

func startAudited(t *testing.T, p *policy.Policy, o auditOpts) *audited {
	t.Helper()
	if o.spec == "" {
		o.spec = "../../examples/payments-api/openapi.json"
	}
	doc, err := openapi.LoadFile(o.spec, openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, _, err := tools.Build(doc)
	if err != nil {
		t.Fatal(err)
	}

	if o.logs == nil {
		o.logs = io.Discard
	}
	if o.path == "" {
		o.path = filepath.Join(t.TempDir(), "audit.jsonl")
	}
	a := &audited{path: o.path}
	a.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"re_1","amount":500}`)
	})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.seen = append(a.seen, r.Method+" "+r.URL.String()+" "+string(body))
		respond := a.api
		a.mu.Unlock()
		respond(w, r)
	}))
	t.Cleanup(api.Close)
	a.server = api
	client, err := upstream.New(api.URL, upstream.Options{APIKey: apiKey})
	if err != nil {
		t.Fatal(err)
	}

	file, err := audit.OpenFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	var sink audit.Sink = file
	if o.sink != nil {
		sink = o.sink(file)
	}
	log, err := audit.New(sink, o.opts)
	if err != nil {
		t.Fatal(err)
	}
	a.log, a.tools, a.client = log, ts, client
	t.Cleanup(func() { _ = log.Close() })

	srv, err := New(Config{Name: "writgate", Version: "test", Tools: ts, Client: client, Policy: p, Audit: log, Secrets: []string{apiKey}, Unresolved: o.unresolved, Found: o.found, Spent: o.spent, SettleAfter: o.settle, CallsPerMinute: o.perMinute,
		NoticeFor: o.notice, Stop: o.stop, Approvals: o.approvals, PastApprovals: o.past, Logger: slog.New(slog.NewTextHandler(o.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	a.srv = srv
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.2"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	a.session = cs
	return a
}

func (a *audited) setAPI(f func(w http.ResponseWriter, r *http.Request)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.api = f
}

func (a *audited) call(t *testing.T, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error: %v", name, err)
	}
	return res
}

func (a *audited) raw(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (a *audited) records(t *testing.T) []audit.Record {
	t.Helper()
	var recs []audit.Record
	for line := range strings.Lines(a.raw(t)) {
		var r audit.Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad line %q: %v", line, err)
		}
		recs = append(recs, r)
	}
	return recs
}

func (a *audited) hits() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.seen)
}

func text(res *mcp.CallToolResult) string { return res.Content[0].(*mcp.TextContent).Text }

var demo = &policy.Policy{Allow: []string{"readonly", "create_refund"}, Digest: "sha256:demo"}

func TestAllowedCallWritesIntentThenOutcome(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	// When the request reaches the API, the intent must already be in the file.
	intentFirst := false
	a.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		data, _ := os.ReadFile(a.path)
		intentFirst = a.hits() == 1 && strings.Contains(string(data), `"type":"intent"`) && bytes.HasSuffix(data, []byte("\n"))
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"re_1","amount":500}`)
	})
	res := a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "amount": 500, "Idempotency-Key": "refund-1"})
	if res.IsError {
		t.Fatalf("result = %s", text(res))
	}
	if !intentFirst {
		t.Error("the request reached the API before the intent record was written")
	}

	recs := a.records(t)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2:\n%s", len(recs), a.raw(t))
	}
	in, out := recs[0], recs[1]
	if in.Type != "intent" || in.Seq != 1 || in.Tool != "create_refund" || in.Client != "test-agent/1.2" ||
		in.Rule != "allow create_refund" || in.Policy != "sha256:demo" || in.CallID == "" {
		t.Errorf("intent = %+v", in)
	}
	if string(in.Arguments) != `{"Idempotency-Key":"refund-1","amount":500,"charge_id":"ch_1"}` {
		t.Errorf("arguments = %s", in.Arguments)
	}
	if in.Request == nil || in.Request.Method != "POST" || !strings.HasSuffix(in.Request.URL, "/charges/ch_1/refunds") || in.Request.IdempotencyKey != "refund-1" {
		t.Errorf("request = %+v", in.Request)
	}
	if out.Type != "outcome" || out.Seq != 2 || out.CallID != in.CallID || out.IntentSeq != 1 || out.Result != "completed" || out.Duration == nil {
		t.Errorf("outcome = %+v", out)
	}
	if out.Response == nil || out.Response.Status != 201 || string(out.Response.Body) != `{"amount":500,"id":"re_1"}` || out.Response.Truncated {
		t.Errorf("response = %+v", out.Response)
	}
	if strings.Contains(a.raw(t), apiKey) {
		t.Error("the upstream API key is in the audit log")
	}
}

func TestDeniedCallWritesOneRecord(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	res := a.call(t, "cancel_refund", map[string]any{"refund_id": "re_1"})
	if text(res) != DeniedMessage("cancel_refund") {
		t.Fatalf("result = %s", text(res))
	}
	recs := a.records(t)
	if len(recs) != 1 || a.hits() != 0 {
		t.Fatalf("records = %d, upstream hits = %d", len(recs), a.hits())
	}
	r := recs[0]
	if r.Type != "denied" || r.Tool != "cancel_refund" || r.Rule != "default deny" || r.Policy != "sha256:demo" ||
		string(r.Arguments) != `{"refund_id":"re_1"}` || r.Request != nil || r.Client != "test-agent/1.2" {
		t.Errorf("record = %+v", r)
	}
}

func TestUnknownToolIsRecorded(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	if _, err := a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "drop_database", Arguments: map[string]any{"token": "hunter2hunter2"}}); err == nil {
		t.Fatal("an unknown tool should stay a protocol error")
	}
	recs := a.records(t)
	if len(recs) != 1 || recs[0].Type != "denied" || recs[0].Tool != "drop_database" || recs[0].Rule != "unknown tool" || recs[0].Arguments != nil {
		t.Errorf("records = %+v", recs)
	}
}

func TestInvalidArgumentsAreRecordedAsNotSent(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	res := a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "amount": "lots"})
	if !res.IsError || !strings.Contains(text(res), "request not sent") {
		t.Fatalf("result = %s", text(res))
	}
	recs := a.records(t)
	if len(recs) != 2 || a.hits() != 0 {
		t.Fatalf("records = %d, upstream hits = %d", len(recs), a.hits())
	}
	if recs[0].Type != "intent" || recs[0].Request != nil {
		t.Errorf("intent = %+v", recs[0])
	}
	if recs[1].Result != "not_sent" || recs[1].Response != nil || recs[1].Duration != nil || !strings.Contains(recs[1].Error, "Invalid arguments") {
		t.Errorf("outcome = %+v", recs[1])
	}
}

func TestNoResponseIsRecordedAsUnknown(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	a.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close() // the request arrived; no response is sent
	})
	res := a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-1"})
	if !res.IsError || !strings.Contains(text(res), "result is unknown") {
		t.Fatalf("result = %s", text(res))
	}
	recs := a.records(t)
	if len(recs) != 2 || recs[1].Result != "unknown" || recs[1].Error == "" || recs[1].Response != nil || recs[1].Duration == nil {
		t.Errorf("records = %+v", recs)
	}
}

func TestErrorResponseIsStillCompleted(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	a.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, "refund exceeds the charge")
	})
	a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-1"})
	out := a.records(t)[1]
	if out.Result != "completed" || out.Response.Status != 409 || out.Response.BodyText != "refund exceeds the charge" || out.Response.Body != nil {
		t.Errorf("outcome = %+v, response = %+v", out, out.Response)
	}
}

// flakySink fails every write from the nth on.
type flakySink struct {
	audit.Sink
	failFrom int
	writes   int
}

func (s *flakySink) Write(line []byte, durable bool) error {
	s.writes++
	if s.writes >= s.failFrom {
		return errors.New("disk full")
	}
	return s.Sink.Write(line, durable)
}

func TestCallIsRefusedWhenTheIntentCannotBeWritten(t *testing.T) {
	a := startAudited(t, demo, auditOpts{sink: func(s audit.Sink) audit.Sink { return &flakySink{Sink: s, failFrom: 1} }})
	res := a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-1"})
	if !res.IsError || !strings.Contains(text(res), "Request not sent") {
		t.Fatalf("result = %s", text(res))
	}
	if a.hits() != 0 {
		t.Error("the request was sent although the intent could not be written")
	}
	// Reads are refused too: nothing happens off the record.
	if res := a.call(t, "list_charges", nil); text(res) != StoppedMessage || a.hits() != 0 {
		t.Errorf("second call: %s (upstream hits %d)", text(res), a.hits())
	}
}

// If the outcome can't be written, the refund has still happened. The agent
// gets the real result (an error would invite a retry), and writgate takes
// no more calls.
func TestOutcomeWriteFailureReturnsTheResultThenStops(t *testing.T) {
	a := startAudited(t, demo, auditOpts{sink: func(s audit.Sink) audit.Sink { return &flakySink{Sink: s, failFrom: 2} }})
	res := a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-1"})
	if res.IsError || !strings.Contains(text(res), "re_1") {
		t.Fatalf("result = %s", text(res))
	}
	if recs := a.records(t); len(recs) != 1 || recs[0].Type != "intent" {
		t.Fatalf("records = %+v", recs)
	}
	res = a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-2"})
	if text(res) != StoppedMessage || a.hits() != 1 {
		t.Errorf("second call: %s (upstream hits %d)", text(res), a.hits())
	}
}

// docs/SPEC.md section 6: a value marked sensitive never appears anywhere
// in a record. The API here does its worst: it echoes every secret back in
// marked fields, unmarked fields, error text and non-JSON bodies.
func TestSensitiveValuesNeverAppear(t *testing.T) {
	secrets := map[string]string{
		"card token (path)":  "tok_9f8e7d6c5b4a",
		"pin (query)":        "pin-8642-9753",
		"card number (body)": "4242424242424242",
		"cvv (nested body)":  "cvv-135-791",
		"session token":      "sess_a1b2c3d4e5f6",
		"upstream API key":   apiKey,
	}
	args := map[string]any{
		"card_token":  secrets["card token (path)"],
		"pin":         secrets["pin (query)"],
		"note":        "customer read out " + secrets["card number (body)"],
		"card_number": secrets["card number (body)"],
		"holder":      "A Customer",
		"amount":      1999,
		"billing":     map[string]any{"postcode": "N1 9GU", "cvv": secrets["cvv (nested body)"]},
	}
	echo := "token " + secrets["card token (path)"] + " pin " + secrets["pin (query)"] + " card " + secrets["card number (body)"] +
		" cvv " + secrets["cvv (nested body)"] + " key " + apiKey

	responses := map[string]func(w http.ResponseWriter, r *http.Request){
		"JSON": func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":            "ver_1",
				"session_token": secrets["session token"],
				"message":       echo + " session " + secrets["session token"],
				"request":       map[string]any{"url": r.URL.String(), "auth": r.Header.Get("Authorization")},
				"card_number":   secrets["card number (body)"],
			})
		},
		"error text": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "rejected: "+echo)
		},
		"oversized JSON": func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"pad": strings.Repeat("x", audit.MaxBody), "message": echo})
		},
		"no response": func(w http.ResponseWriter, _ *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
		},
	}
	for name, respond := range responses {
		t.Run(name, func(t *testing.T) {
			a := startAudited(t, &policy.Policy{Allow: []string{"*"}}, auditOpts{spec: "testdata/cards.openapi.yaml"})
			a.setAPI(respond)
			a.call(t, "verify_card", args)

			// The API must have received the real values...
			if a.hits() != 1 {
				t.Fatalf("upstream hits = %d", a.hits())
			}
			for _, s := range []string{"tok_9f8e7d6c5b4a", "pin-8642-9753", "4242424242424242", "cvv-135-791"} {
				if !strings.Contains(a.seen[0], s) {
					t.Errorf("the API didn't receive %q: %s", s, a.seen[0])
				}
			}
			// ...and the log none of them.
			log := a.raw(t)
			for what, s := range secrets {
				if strings.Contains(log, s) {
					t.Errorf("%s (%q) is in the audit log:\n%s", what, s, log)
				}
			}
			recs := a.records(t)
			if len(recs) != 2 {
				t.Fatalf("records = %d", len(recs))
			}
			if !strings.Contains(recs[0].Request.URL, "/cards/"+audit.Marker+"/verify?note=") || !strings.Contains(recs[0].Request.URL, "pin="+audit.Marker) {
				t.Errorf("url = %s", recs[0].Request.URL)
			}
			// Ordinary values stay readable, and the record says what was removed.
			if !strings.Contains(log, "A Customer") || !strings.Contains(log, "N1 9GU") || !strings.Contains(log, `"amount":1999`) {
				t.Errorf("ordinary values were lost:\n%s", log)
			}
			got := strings.Join(recs[0].Redacted, " ")
			if got != "arguments.billing.cvv arguments.card_number arguments.card_token arguments.pin arguments.note request.url" {
				t.Errorf("redacted = %q", got)
			}
		})
	}

	t.Run("denied call", func(t *testing.T) {
		a := startAudited(t, policy.Default(), auditOpts{spec: "testdata/cards.openapi.yaml"})
		a.call(t, "verify_card", args)
		log := a.raw(t)
		for what, s := range secrets {
			if strings.Contains(log, s) {
				t.Errorf("%s (%q) is in the audit log:\n%s", what, s, log)
			}
		}
		if !strings.Contains(log, `"type":"denied"`) || !strings.Contains(log, "A Customer") {
			t.Errorf("log = %s", log)
		}
	})
}

func TestMarkerMatchesUpstream(t *testing.T) {
	if audit.Marker != upstream.Redacted {
		t.Errorf("audit.Marker %q != upstream.Redacted %q", audit.Marker, upstream.Redacted)
	}
}

func noResponse(w http.ResponseWriter, _ *http.Request) {
	conn, _, _ := w.(http.Hijacker).Hijack()
	_ = conn.Close()
}

// writes counts the requests the API received that could change something.
func (a *audited) writes() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, s := range a.seen {
		if !strings.HasPrefix(s, "GET ") {
			n++
		}
	}
	return n
}

func (a *audited) refund(t *testing.T, key string, more map[string]any) *mcp.CallToolResult {
	t.Helper()
	args := map[string]any{"charge_id": "ch_1", "Idempotency-Key": key}
	maps.Copy(args, more)
	return a.call(t, "create_refund", args)
}

// verified checks the chain and returns how many calls are still unknown.
func (a *audited) verified(t *testing.T) int {
	t.Helper()
	rep, err := audit.Verify(strings.NewReader(a.raw(t)), nil)
	if err != nil || !rep.OK() {
		t.Fatalf("verify: %+v, %v", rep, err)
	}
	return len(rep.Unknown)
}

// api answers writes with write, and lookups with a list of the refunds
// that have the given keys.
func api(write http.HandlerFunc, applied ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			write(w, r)
			return
		}
		data := []map[string]any{}
		if key := r.URL.Query().Get("idempotency_key"); slices.Contains(applied, key) {
			data = append(data, map[string]any{"id": "re_of_" + key, "idempotency_key": key})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "has_more": false})
	}
}

// blockedBy reports whether a call was refused because of an unresolved one
// with the given key, which is still safe to use.
func blockedBy(res *mcp.CallToolResult, key string) bool {
	return strings.Contains(text(res), "has an unknown result") && strings.Contains(text(res), "Retry with the same Idempotency-Key ("+key+")")
}

func created(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, `{"id":"re_1","amount":500}`)
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

// An agent that gets "result unknown" must not be able to refund twice by
// trying again with a fresh key, however it words the second try.
func TestUnresolvedCallBlocksTheSameActionUnderANewKey(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	a.setAPI(noResponse)
	amount := map[string]any{"amount": 1250}
	if res := a.refund(t, "refund-1", amount); !strings.Contains(text(res), "result is unknown") {
		t.Fatalf("first call: %s", text(res))
	}
	// The API is back and has nothing under refund-1. It is too early to
	// believe that, so the refund stays unresolved.
	a.setAPI(api(created))
	for name, more := range map[string]map[string]any{
		"the same":            amount,
		"1250.0":              {"amount": json.RawMessage("1250.0")},
		"1.25e3":              {"amount": json.RawMessage("1.25e3")},
		"a reason added":      {"amount": 1250, "reason": "duplicate"},
		"the amount left out": nil,
		"another amount":      {"amount": 300},
	} {
		if res := a.refund(t, "refund-2", more); !blockedBy(res, "refund-1") || a.writes() != 1 {
			t.Fatalf("%s: %s (writes %d)", name, text(res), a.writes())
		}
	}
	if res := a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "amount": 1250}); !res.IsError || a.writes() != 1 {
		t.Errorf("no key: %s (writes %d)", text(res), a.writes())
	}
	recs := a.records(t)
	for _, r := range recs {
		if r.Type == "denied" && (r.Rule != "unresolved call: record 1" || r.Request != nil) {
			t.Errorf("record = %+v", r)
		}
	}
	// Another charge is not held up, nor is a read.
	if res := a.refund(t, "refund-3", map[string]any{"charge_id": "ch_2"}); res.IsError {
		t.Errorf("a refund on another charge was refused: %s", text(res))
	}
	if res := a.call(t, "list_charges", nil); res.IsError {
		t.Errorf("a read was refused: %s", text(res))
	}

	// The same key is the safe retry. Once the API accepts it, the first
	// attempt is settled and the action is free again.
	if res := a.refund(t, "refund-1", amount); res.IsError {
		t.Fatalf("retry with the same key: %s", text(res))
	}
	recs = a.records(t)
	last := recs[len(recs)-1]
	if last.Type != "recovered" || last.IntentSeq != 1 || last.Result != "applied" || last.CallID != recs[0].CallID {
		t.Errorf("record = %+v", last)
	}
	if res := a.refund(t, "refund-4", amount); res.IsError {
		t.Errorf("after settling, a new key was still refused: %s", text(res))
	}
	if n := a.verified(t); n != 0 {
		t.Errorf("%d calls still unknown", n)
	}
}

// Calls left unknown by an earlier run block the same way, each of them.
func TestUnresolvedCallsFromTheLogBlock(t *testing.T) {
	old := func(seq uint64, key string) audit.Record {
		return audit.Record{
			Seq: seq, Type: audit.TypeIntent, CallID: "call-" + key, Tool: "create_refund", Time: time.Now().UTC().Format(time.RFC3339),
			Arguments: json.RawMessage(`{"Idempotency-Key":"` + key + `","amount":500,"charge_id":"ch_1"}`),
			Request:   &audit.Request{Method: "POST", URL: "http://x/charges/ch_1/refunds", IdempotencyKey: key},
		}
	}
	a := startAudited(t, demo, auditOpts{unresolved: []audit.Record{old(7, "old-1"), old(9, "old-2")}})
	a.setAPI(api(created))
	if res := a.refund(t, "refund-new", nil); !blockedBy(res, "old-1") || a.writes() != 0 {
		t.Errorf("result = %s (writes %d)", text(res), a.writes())
	}
	if res := a.refund(t, "old-1", nil); !blockedBy(res, "old-2") || a.writes() != 0 {
		t.Errorf("the key of one of two: %s (writes %d)", text(res), a.writes())
	}
	if res := a.refund(t, "refund-new", map[string]any{"charge_id": "ch_2"}); res.IsError {
		t.Errorf("a refund on another charge was refused: %s", text(res))
	}
}

// A 5xx or 408 can come after the refund was made: a gateway that gave up
// waiting, or an API that failed on its way out.
func TestAnUncertainStatusCountsAsUnknown(t *testing.T) {
	for _, code := range []int{408, 500, 502, 503, 504, 599} {
		a := startAudited(t, demo, auditOpts{})
		a.setAPI(api(status(code)))
		if res := a.refund(t, "refund-1", nil); !res.IsError || !strings.Contains(text(res), "The result is unknown") {
			t.Errorf("%d: %s", code, text(res))
		}
		out := a.records(t)[1]
		if out.Result != "unknown" || out.Response == nil || out.Response.Status != code || out.Error == "" || a.verified(t) != 1 {
			t.Errorf("%d: outcome = %+v", code, out)
		}
		a.setAPI(api(created))
		if res := a.refund(t, "refund-2", nil); !blockedBy(res, "refund-1") || a.writes() != 1 {
			t.Errorf("%d: new key: %s (writes %d)", code, text(res), a.writes())
		}
		if res := a.refund(t, "refund-1", nil); res.IsError || a.verified(t) != 0 {
			t.Errorf("%d: same key: %s", code, text(res))
		}
	}
	// A clear refusal by the API leaves the agent free to try something else.
	for _, code := range []int{400, 402, 409, 422, 429} {
		a := startAudited(t, demo, auditOpts{})
		a.setAPI(api(status(code)))
		a.refund(t, "refund-1", nil)
		a.refund(t, "refund-2", nil)
		if a.writes() != 2 || a.verified(t) != 0 {
			t.Errorf("%d: writes = %d", code, a.writes())
		}
	}
	// A failed read is just a failed read.
	a := startAudited(t, demo, auditOpts{})
	a.setAPI(status(500))
	a.call(t, "list_charges", nil)
	if out := a.records(t)[1]; out.Result != "completed" {
		t.Errorf("read: outcome = %+v", out)
	}
}

// A retry under a new key asks the API about the first attempt, so nobody
// has to restart writgate to settle it.
func TestARetrySettlesTheEarlierAttempt(t *testing.T) {
	t.Run("it happened", func(t *testing.T) {
		a := startAudited(t, demo, auditOpts{})
		a.setAPI(api(status(504), "refund-1"))
		a.refund(t, "refund-1", nil)
		if res := a.refund(t, "refund-2", nil); !strings.Contains(text(res), "did reach the API: the API has re_of_refund-1") || a.writes() != 1 {
			t.Fatalf("result = %s (writes %d)", text(res), a.writes())
		}
		if a.verified(t) != 0 {
			t.Error("the first attempt is still unknown")
		}
		// A retry sent at the same moment gets the same answer.
		if res := a.refund(t, "refund-2", nil); !strings.Contains(text(res), "did reach the API") {
			t.Errorf("a second retry: %s", text(res))
		}
		_ = a.log.Close()
		a = restart(t, a) // told a while ago
		a.setAPI(api(created))
		if res := a.refund(t, "refund-3", nil); res.IsError {
			t.Errorf("a refund meant on purpose was refused: %s", text(res))
		}
	})
	t.Run("it didn't", func(t *testing.T) {
		a := startAudited(t, demo, auditOpts{settle: -1})
		a.setAPI(api(status(504)))
		a.refund(t, "refund-1", nil)
		a.setAPI(api(created))
		if res := a.refund(t, "refund-2", nil); res.IsError || a.writes() != 2 || a.verified(t) != 0 {
			t.Errorf("result = %s (writes %d)", text(res), a.writes())
		}
	})
}

func TestTheSameActionIsNotSentTwiceAtOnce(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	arrived, answer := make(chan struct{}, 10), make(chan struct{})
	a.setAPI(api(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-answer
		created(w, r)
	}))
	send := func(key string) <-chan *mcp.CallToolResult {
		out := make(chan *mcp.CallToolResult, 1)
		go func() {
			res, _ := a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_refund",
				Arguments: map[string]any{"charge_id": "ch_1", "Idempotency-Key": key}})
			out <- res
		}()
		return out
	}
	first := send("refund-1")
	<-arrived
	if res := a.refund(t, "refund-2", map[string]any{"amount": 1250}); text(res) != InProgressMessage("create_refund", "refund-1") {
		t.Errorf("new key: %s", text(res))
	}
	same := send("refund-1") // the API applies one key once
	<-arrived
	if res := a.refund(t, "refund-2", nil); !res.IsError {
		t.Errorf("new key while two are on their way: %s", text(res))
	}
	close(answer)
	if res := <-first; res == nil || res.IsError {
		t.Errorf("first call: %+v", res)
	}
	<-same
	if a.writes() != 2 {
		t.Errorf("writes = %d", a.writes())
	}
	if res := a.refund(t, "refund-2", nil); res.IsError {
		t.Errorf("after the first was answered: %s", text(res))
	}
	if n := len(a.records(t)); a.verified(t) != 0 || n != 8 {
		t.Errorf("%d records:\n%s", n, a.raw(t))
	}
}

// Many at once, for the race detector: one refund goes out.
func TestAFloodOfTheSameActionSendsOne(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	a.setAPI(api(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		noResponse(w, r)
	}))
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			_, _ = a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_refund",
				Arguments: map[string]any{"charge_id": "ch_1", "Idempotency-Key": fmt.Sprintf("refund-%d", i)}})
		})
	}
	wg.Wait()
	if a.writes() != 1 {
		t.Errorf("writes = %d, want 1", a.writes())
	}
	a.verified(t)
}

// Doing a DELETE twice does nothing more, so one that failed can be tried
// again, and the second answer settles the first.
func TestAFailedDeleteCanBeRepeated(t *testing.T) {
	a := startAudited(t, &policy.Policy{Allow: []string{"*"}}, auditOpts{})
	a.setAPI(status(500))
	a.call(t, "cancel_refund", map[string]any{"refund_id": "re_1"})
	if a.verified(t) != 1 {
		t.Error("a 500 to a DELETE should be unknown")
	}
	a.setAPI(status(204))
	if res := a.call(t, "cancel_refund", map[string]any{"refund_id": "re_1"}); res.IsError || a.verified(t) != 0 {
		t.Errorf("second DELETE: %s, log:\n%s", text(res), a.raw(t))
	}
}

func TestOversizedCallsLeaveSmallRecords(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	big := strings.Repeat("A", 1<<20)
	a.call(t, "cancel_refund", map[string]any{"refund_id": big})                    // denied
	a.call(t, "get_charge", map[string]any{"charge_id": big})                       // too long to send
	a.refund(t, "refund-1", map[string]any{"amount": big})                          // invalid
	a.refund(t, "refund-1", map[string]any{big: 1})                                 // an unknown field
	a.refund(t, big, nil)                                                           // the key
	_, _ = a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: big}) // an unknown tool
	if a.hits() != 0 {
		t.Errorf("upstream hits = %d", a.hits())
	}
	for _, r := range a.records(t) {
		line, _ := json.Marshal(r)
		if len(line) > audit.MaxArguments+audit.MaxText+1024 {
			t.Errorf("record %d (%s) is %d bytes: %.200s", r.Seq, r.Type, len(line), line)
		}
	}
}

func TestCallsOverTheLimitAreRefusedAndRecordedOnce(t *testing.T) {
	a := startAudited(t, demo, auditOpts{perMinute: 12})
	refused := 0
	for range 50 {
		if res := a.call(t, "cancel_refund", map[string]any{"refund_id": "re_1"}); text(res) == LimitedMessage {
			refused++
		}
	}
	if refused != 38 {
		t.Errorf("refused = %d of 50", refused)
	}
	over := 0
	for _, r := range a.records(t) {
		if r.Rule == "over the limit of 12 calls a minute" {
			over++
		}
	}
	if over != 1 || len(a.records(t)) != 13 {
		t.Errorf("%d records over the limit, %d in all", over, len(a.records(t)))
	}
}

func TestActionComparesByValue(t *testing.T) {
	doc, err := openapi.LoadFile("../../examples/payments-api/openapi.json", openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, _, err := tools.Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ts, func(tl *tools.Tool) bool { return tl.Name() == "create_charge" })
	act := func(amount string) string {
		return ts[i].Action([]byte(`{"customer_id":"cus_1","Idempotency-Key":"k` + strings.Trim(amount, `"`) + `","amount":` + amount + `}`)).String()
	}
	for _, same := range []string{"1250.0", "1.25e3", "125000e-2", "12.5E+2", `"1250"`, `"1250.00"`, `"1.25e3"`, `"+1250.0"`, `"1250 "`, `"01250.00"`} {
		if act(same) != act("1250") {
			t.Errorf("%s and 1250 differ: %s", same, act(same))
		}
	}
	for _, other := range []string{"1251", "-1250", "1250.0000000000000000001", "0", "1e999999999", "1e-9000000", "12345678901234567890", `"01250"`, `"1,250"`} {
		if act(other) == act("1250") {
			t.Errorf("%s and 1250 are the same", other)
		}
	}
	if act("12345678901234567890") == act("12345678901234567891") {
		t.Error("two large amounts are the same")
	}
}

// restart serves the same log again, the way serve does: what recovery
// finds is settled first, and what no agent was told is passed on. It is as
// if the minute a notice lasts had passed.
func restart(t *testing.T, a *audited) *audited {
	t.Helper()
	found, spent, err := recovery.History(audit.File(a.path))
	if err != nil {
		t.Fatal(err)
	}
	pending, err := recovery.Pending(audit.File(a.path))
	if err != nil {
		t.Fatal(err)
	}
	b := startAudited(t, demo, auditOpts{path: a.path, unresolved: pending, found: found, spent: spent, notice: -1})
	return b
}

// Recovery at startup can find the refund the agent was told is unknown.
// The agent must hear that before a second refund under a new key goes out.
func TestARefundFoundAfterARestartIsReportedOnce(t *testing.T) {
	const detail = "the API has re_1 for this Idempotency-Key"
	lost := func(t *testing.T) *audited {
		a := startAudited(t, demo, auditOpts{})
		a.setAPI(noResponse)
		a.refund(t, "refund-1", nil)
		// What `audit recover` or a restart writes.
		if _, err := a.log.Append(&audit.Record{Type: audit.TypeRecovered, CallID: a.records(t)[0].CallID, IntentSeq: 1, Tool: "create_refund",
			Request: &audit.Request{Method: "GET", URL: "http://x"}, Result: audit.ResultApplied, Error: detail}, true); err != nil {
			t.Fatal(err)
		}
		_ = a.log.Close()
		return a
	}
	t.Run("a new key", func(t *testing.T) {
		a := restart(t, lost(t))
		a.setAPI(api(created))
		// Told once, then free: the second refund may be meant.
		if res := a.refund(t, "refund-2", nil); text(res) != AppliedMessage("create_refund", "refund-1", detail) || a.writes() != 0 {
			t.Fatalf("result = %s (writes %d)", text(res), a.writes())
		}
		_ = a.log.Close()
		// The minute the notice lasts goes on after a restart...
		found, spent, err := recovery.History(audit.File(a.path))
		if err != nil {
			t.Fatal(err)
		}
		a = startAudited(t, demo, auditOpts{path: a.path, found: found, spent: spent})
		if res := a.refund(t, "refund-3", nil); !strings.Contains(text(res), "did reach the API") {
			t.Errorf("right after a restart: %s", text(res))
		}
		_ = a.log.Close()
		// ...and a later one doesn't tell it again.
		a = restart(t, a)
		a.setAPI(api(created))
		if res := a.refund(t, "refund-3", nil); res.IsError || a.writes() != 1 {
			t.Errorf("after being told: %s (writes %d)", text(res), a.writes())
		}
	})
	t.Run("the same key", func(t *testing.T) {
		a := restart(t, lost(t))
		a.setAPI(api(created))
		// The API may have forgotten the key, so this is refused for good.
		for range 2 {
			if res := a.refund(t, "refund-1", nil); text(res) != AppliedMessage("create_refund", "refund-1", detail) {
				t.Fatalf("result = %s", text(res))
			}
			a.verified(t)
			_ = a.log.Close()
			a = restart(t, a)
			a.setAPI(api(created))
		}
		if res := a.refund(t, "refund-2", nil); res.IsError || a.writes() != 1 {
			t.Errorf("the agent knew, and was still refused: %s", text(res))
		}
	})
	t.Run("the same key on another charge", func(t *testing.T) {
		a := restart(t, lost(t))
		a.setAPI(api(created))
		if res := a.refund(t, "refund-1", map[string]any{"charge_id": "ch_2"}); text(res) != KeyUsedMessage("create_refund", "refund-1", false) || a.writes() != 0 {
			t.Fatalf("result = %s", text(res))
		}
		_ = a.log.Close()
		a = restart(t, a)
		if res := a.refund(t, "refund-2", nil); text(res) != AppliedMessage("create_refund", "refund-1", detail) {
			t.Errorf("nobody was told about ch_1: %s", text(res))
		}
	})
}

// A key marked sensitive is "[redacted]" in the log. Two different ones
// must not be taken for the same key.
func TestRedactedKeysAreNotTheSameKey(t *testing.T) {
	a := startAudited(t, demo, auditOpts{unresolved: []audit.Record{{
		Seq: 7, Type: audit.TypeIntent, CallID: "old", Tool: "create_refund", Time: "2026-01-01T00:00:00Z",
		Arguments: json.RawMessage(`{"Idempotency-Key":"[redacted]","charge_id":"ch_1"}`),
		Request:   &audit.Request{Method: "POST", URL: "http://x/charges/ch_1/refunds", IdempotencyKey: audit.Marker},
	}}})
	a.setAPI(api(created))
	if res := a.refund(t, audit.Marker, nil); !res.IsError || a.writes() != 0 {
		t.Errorf("result = %s (writes %d)", text(res), a.writes())
	}
	// In memory the real keys are compared.
	a.setAPI(noResponse)
	other := map[string]any{"charge_id": "ch_2"}
	a.refund(t, "key-"+apiKey, other)
	a.setAPI(api(created))
	if res := a.refund(t, "key2-"+apiKey, other); !res.IsError || strings.Contains(text(res), apiKey) || a.writes() != 1 {
		t.Errorf("another key: %s (writes %d)", text(res), a.writes())
	}
	if res := a.refund(t, "key-"+apiKey, other); res.IsError {
		t.Errorf("the same key: %s", text(res))
	}
}

// Without field names nothing says which part of the text is a secret.
func TestUnreadableArgumentsAreNotLogged(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	for _, tool := range []string{"create_refund", "cancel_refund"} { // served, denied
		for _, raw := range []string{`"{\"pass\":\"hunter2hunter2\"}"`, `["hunter2hunter2"]`, `"hunter2hunter2"`} {
			_, _ = a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: json.RawMessage(raw)})
		}
	}
	log := a.raw(t)
	if strings.Contains(log, "hunter2") || strings.Count(log, "[unreadable: ") != 6 || a.hits() != 0 {
		t.Errorf("log = %s", log)
	}
	_, _ = a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "tool-" + apiKey})
	if log := a.raw(t); strings.Contains(log, apiKey) {
		t.Errorf("log = %s", log)
	}
}
