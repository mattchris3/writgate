package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/openapi"
	"github.com/mattchris3/writgate/internal/policy"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

const apiKey = "sk_test_upstream_key"

// audited is a writgate server with an audit log, in front of a fake API.
type audited struct {
	session *mcp.ClientSession
	srv     *mcp.Server
	path    string // the audit log file
	api     func(w http.ResponseWriter, r *http.Request)
	mu      sync.Mutex
	seen    []string // "METHOD url body" of each request the API received
}

type auditOpts struct {
	spec       string
	sink       func(audit.Sink) audit.Sink // wraps the file sink, to inject failures
	unresolved []audit.Record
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

	a := &audited{path: filepath.Join(t.TempDir(), "audit.jsonl")}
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
	log, err := audit.New(sink, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	srv, err := New(Config{Name: "writgate", Version: "test", Tools: ts, Client: client, Policy: p, Audit: log, Secrets: []string{apiKey}, Unresolved: o.unresolved})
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

// An agent that gets "result unknown" must not be able to refund twice by
// trying again with a fresh key.
func TestUnresolvedCallBlocksTheSameActionUnderANewKey(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"id":"re_1","amount":500}`) }
	a.setAPI(noResponse)
	refund := func(key string, amount int) *mcp.CallToolResult {
		return a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "amount": amount, "Idempotency-Key": key})
	}
	if res := refund("refund-1", 500); !strings.Contains(text(res), "result is unknown") {
		t.Fatalf("first call: %s", text(res))
	}
	a.setAPI(ok)

	// Same action, new key: refused, and written down.
	res := refund("refund-2", 500)
	if text(res) != UnresolvedMessage("create_refund", "refund-1") || a.hits() != 1 {
		t.Fatalf("new key: %s (upstream hits %d)", text(res), a.hits())
	}
	recs := a.records(t)
	if last := recs[len(recs)-1]; last.Type != "denied" || last.Rule != "unresolved call: record 1" || last.Request != nil {
		t.Errorf("record = %+v", last)
	}
	// A different refund is not held up, nor is a read.
	if res := refund("refund-3", 300); res.IsError {
		t.Errorf("a different amount was refused: %s", text(res))
	}
	if res := a.call(t, "list_charges", nil); res.IsError {
		t.Errorf("a read was refused: %s", text(res))
	}

	// The same key is the safe retry. Once the API accepts it, the first
	// attempt is settled and the action is free again.
	if res := refund("refund-1", 500); res.IsError {
		t.Fatalf("retry with the same key: %s", text(res))
	}
	recs = a.records(t)
	last := recs[len(recs)-1]
	if last.Type != "recovered" || last.IntentSeq != 1 || last.Result != "applied" || last.CallID != recs[0].CallID {
		t.Errorf("record = %+v", last)
	}
	if res := refund("refund-4", 500); res.IsError {
		t.Errorf("after settling, a new key was still refused: %s", text(res))
	}

	f, _ := os.Open(a.path)
	defer func() { _ = f.Close() }()
	if rep, err := audit.Verify(f, nil); err != nil || !rep.OK() || len(rep.Unknown) != 0 {
		t.Errorf("verify: %+v, %v", rep, err)
	}
}

// Calls left unknown by an earlier run block the same way.
func TestUnresolvedCallsFromTheLogBlock(t *testing.T) {
	old := audit.Record{
		Seq: 7, Type: audit.TypeIntent, CallID: "old-call", Tool: "create_refund",
		Arguments: json.RawMessage(`{"Idempotency-Key":"refund-old","amount":500,"charge_id":"ch_1"}`),
		Request:   &audit.Request{Method: "POST", URL: "http://x/charges/ch_1/refunds", IdempotencyKey: "refund-old"},
	}
	a := startAudited(t, demo, auditOpts{unresolved: []audit.Record{old}})
	res := a.call(t, "create_refund", map[string]any{"amount": 500, "charge_id": "ch_1", "Idempotency-Key": "refund-new"})
	if text(res) != UnresolvedMessage("create_refund", "refund-old") || a.hits() != 0 {
		t.Errorf("result = %s (upstream hits %d)", text(res), a.hits())
	}
	if res := a.call(t, "create_refund", map[string]any{"amount": 500, "charge_id": "ch_2", "Idempotency-Key": "refund-new"}); res.IsError {
		t.Errorf("a refund on another charge was refused: %s", text(res))
	}
}
