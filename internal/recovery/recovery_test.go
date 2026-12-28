package recovery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/openapi"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

const apiKey = "sk_test_upstream_key"

// world is a log, and a fake payments API that has one refund on charge
// ch_1, made with the key "refund-applied".
type world struct {
	t       *testing.T
	path    string
	log     *audit.Log
	rec     *Recoverer
	mu      sync.Mutex
	lookups []string // the URL of each request the API received
	respond func(w http.ResponseWriter, r *http.Request)
}

func (w *world) setRespond(f func(w http.ResponseWriter, r *http.Request)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.respond = f
}

func (w *world) seen() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.lookups)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	doc, err := openapi.LoadFile("../../examples/payments-api/openapi.json", openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, _, err := tools.Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, path: filepath.Join(t.TempDir(), "audit.jsonl")}
	w.setRespond(func(rw http.ResponseWriter, r *http.Request) {
		data := []map[string]any{}
		if r.URL.Query().Get("idempotency_key") == "refund-applied" {
			data = append(data, map[string]any{"id": "re_1", "amount": 500, "idempotency_key": "refund-applied"})
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"data": data, "has_more": false})
	})
	api := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("recovery sent a %s: it must only read", r.Method)
		}
		w.mu.Lock()
		w.lookups = append(w.lookups, r.URL.String())
		respond := w.respond
		w.mu.Unlock()
		respond(rw, r)
	}))
	t.Cleanup(api.Close)
	client, err := upstream.New(api.URL, upstream.Options{APIKey: apiKey})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := audit.OpenFile(w.path)
	if err != nil {
		t.Fatal(err)
	}
	w.log, err = audit.New(sink, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.log.Close() })
	w.rec = &Recoverer{Client: client, Tools: ts, Log: w.log, Secrets: []string{apiKey}, SettleAfter: -1}
	return w
}

// intent writes an intent with no outcome, as a crash would leave it.
func (w *world) intent(tool, args, method, url, key string) {
	w.t.Helper()
	r := &audit.Record{Type: audit.TypeIntent, CallID: "call-" + key, Tool: tool, Arguments: json.RawMessage(args)}
	if method != "" {
		r.Request = &audit.Request{Method: method, URL: url, IdempotencyKey: key}
	}
	if _, err := w.log.Append(r, true); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) refund(key string) {
	w.intent("create_refund", `{"Idempotency-Key":"`+key+`","amount":500,"charge_id":"ch_1"}`, "POST", "http://api/charges/ch_1/refunds", key)
}

func (w *world) run() []Settled {
	w.t.Helper()
	pending, err := Pending(audit.File(w.path))
	if err != nil {
		w.t.Fatal(err)
	}
	settled, err := w.rec.Run(context.Background(), pending)
	if err != nil {
		w.t.Fatal(err)
	}
	return settled
}

func (w *world) lastRecord() audit.Record {
	w.t.Helper()
	data, _ := os.ReadFile(w.path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var r audit.Record
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &r); err != nil {
		w.t.Fatal(err)
	}
	return r
}

func TestAppliedCallIsFoundByItsKey(t *testing.T) {
	w := newWorld(t)
	w.refund("refund-applied")
	got := w.run()
	if len(got) != 1 || got[0].Result != audit.ResultApplied || !strings.Contains(got[0].Detail, "re_1") {
		t.Fatalf("settled = %+v", got)
	}
	if len(w.seen()) != 1 || w.seen()[0] != "/charges/ch_1/refunds?idempotency_key=refund-applied" {
		t.Errorf("lookups = %v", w.seen())
	}
	r := w.lastRecord()
	if r.Type != "recovered" || r.IntentSeq != 1 || r.CallID != "call-refund-applied" || r.Tool != "create_refund" || r.Result != "applied" ||
		r.Request == nil || r.Request.Method != "GET" || r.Response == nil || r.Response.Status != 200 || !strings.Contains(string(r.Response.Body), "re_1") {
		t.Errorf("record = %+v", r)
	}

	// Settled: a second run has nothing to do, and the log still verifies.
	if again := w.run(); len(again) != 0 || len(w.seen()) != 1 {
		t.Errorf("second run settled %+v with %d lookups", again, len(w.seen()))
	}
	f, _ := os.Open(w.path)
	defer func() { _ = f.Close() }()
	if rep, err := audit.Verify(f, nil); err != nil || !rep.OK() || len(rep.Unknown) != 0 {
		t.Errorf("verify: %+v, %v", rep, err)
	}
}

func TestCallTheAPINeverSawIsNotApplied(t *testing.T) {
	w := newWorld(t)
	w.refund("refund-lost")
	if got := w.run(); len(got) != 1 || got[0].Result != audit.ResultNotApplied {
		t.Fatalf("settled = %+v", got)
	}
	if again := w.run(); len(again) != 0 {
		t.Errorf("a settled call was recovered again: %+v", again)
	}
}

// answer makes the API answer the lookup with body.
func answer(body string) func(*world) {
	return func(w *world) {
		w.refund("refund-x")
		w.setRespond(func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte(body)) })
	}
}

func TestAnEmptyListMeansNotApplied(t *testing.T) {
	for _, body := range []string{`[]`, `{"data":[]}`, `{"data":[],"has_more":false,"next_cursor":null,"total":0}`, `{"object":"list","url":"/refunds","data":[],"has_more":false}`,
		`{"status":"ok","success":true,"data":[],"meta":{"page":1,"total_pages":1,"per_page":20,"total":0},"errors":[],"error":null}`,
		`{"data":[],"generated_at":"2026-12-25T10:00:00Z","last":"/refunds?page=1&per_page=20"}`} {
		w := newWorld(t)
		answer(body)(w)
		if got := w.run(); len(got) != 1 || got[0].Result != audit.ResultNotApplied {
			t.Errorf("%s: settled = %+v", body, got)
		}
	}
}

// A filter the lookup could also take may be on something that has changed
// since: the order was pending, and is paid by now.
func TestTheLookupIsAskedWithoutAnOptionalFilterFirst(t *testing.T) {
	doc, err := openapi.Load([]byte(`{"openapi":"3.1.0","info":{"title":"Shop","version":"1"},"paths":{"/shops/{shop}/orders":{
		"get":{"operationId":"find","parameters":[{"name":"shop","in":"path","required":true,"schema":{"type":"string"}},
			{"name":"status","in":"query","schema":{"type":"string"}},{"name":"idempotency_key","in":"query","schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}},
		"post":{"operationId":"order","x-writgate-lookup":"find","parameters":[{"name":"shop","in":"path","required":true,"schema":{"type":"string"}},
			{"name":"Idempotency-Key","in":"header","schema":{"type":"string"}}],
			"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"status":{"type":"string"}}}}}},"responses":{"201":{"description":"ok"}}}}}}`), openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	if w.rec.Tools, _, err = tools.Build(doc); err != nil {
		t.Fatal(err)
	}
	w.intent("order", `{"shop":"s1","status":"pending","Idempotency-Key":"k1"}`, "POST", "http://x/shops/s1/orders", "k1")
	w.run()
	if seen := w.seen(); len(seen) != 2 || seen[0] != "/shops/s1/orders?idempotency_key=k1" || seen[1] != "/shops/s1/orders?idempotency_key=k1&status=pending" {
		t.Errorf("lookups = %v", seen)
	}
}

func TestWhatCannotBeSettledStaysUnknown(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(w *world)
		detail  string
		lookups int
	}{
		{"the API is unreachable", func(w *world) {
			w.refund("refund-x")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) {
				conn, _, _ := rw.(http.Hijacker).Hijack()
				_ = conn.Close()
			})
		}, "got no response", 1},
		{"the API fails", func(w *world) {
			w.refund("refund-x")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(500) })
		}, "HTTP 500", 1},
		{"the API answers 404", func(w *world) {
			w.refund("refund-x")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(404) })
		}, "HTTP 404", 1},
		{"the API may still be working on it", func(w *world) {
			w.rec.SettleAfter = 0
			w.refund("refund-x")
		}, "ask again in 1m30s", 1},
		// An API that ignores the search parameter returns every refund.
		// That must not be read as "found".
		{"the API ignores the key", func(w *world) {
			w.refund("refund-x")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) {
				_, _ = rw.Write([]byte(`{"data":[{"id":"re_9","idempotency_key":"someone-else"},{"id":"re_8"}]}`))
			})
		}, "none shows this Idempotency-Key", 1},
		{"the response is not a list", func(w *world) {
			w.refund("refund-x")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte(`{"ok":true}`)) })
		}, "not a list", 1},
		{"the list goes on", func(w *world) {
			w.refund("refund-x")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) {
				_, _ = rw.Write([]byte(`{"data":[],"has_more":true}`))
			})
		}, `its "has_more" says that may not be all`, 1},
		{"null instead of a list", answer("null"), "", 1},
		{"a null list", answer(`{"data":null}`), "", 1},
		{"another way to say it goes on", answer(`{"data":[],"next_cursor":"p2"}`), `"next_cursor"`, 1},
		{"in capitals", answer(`{"data":[],"hasMore":true}`), `"hasMore"`, 1},
		{"it counts more than it shows", answer(`{"data":[],"total_count":1}`), `"total_count"`, 1},
		{"it failed, in the status", answer(`{"status":"error","data":[]}`), `"status"`, 1},
		{"it failed, in a flag", answer(`{"success":false,"data":[]}`), `"success"`, 1},
		{"it failed, in words of its own", answer(`{"data":[],"fault":"db down"}`), `"fault"`, 1},
		{"it isn't complete", answer(`{"data":[],"complete":false}`), `"complete"`, 1},
		{"it is one page of three", answer(`{"data":[],"meta":{"page":1,"pages":3}}`), `"pages"`, 1},
		{"it goes on, in a header", func(w *world) {
			w.refund("refund-x")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Link", `</refunds?page=2>; rel="next"`)
				_, _ = rw.Write([]byte(`[]`))
			})
		}, "Link header", 1},
		{"part of the answer", func(w *world) {
			w.refund("refund-x")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(http.StatusPartialContent)
				_, _ = rw.Write([]byte(`[]`))
			})
		}, "HTTP 206", 1},
		// The key was used before, for a refund of 500; this one is 300.
		{"the key belongs to another refund", func(w *world) {
			w.intent("create_refund", `{"Idempotency-Key":"refund-applied","amount":300,"charge_id":"ch_1"}`, "POST", "http://x/charges/ch_1/refunds", "refund-applied")
		}, "shows another amount", 1},
		{"the key belongs to a refund on another charge", func(w *world) {
			w.intent("create_refund", `{"Idempotency-Key":"refund-applied","charge_id":"ch_2"}`, "POST", "http://x/charges/ch_2/refunds", "refund-applied")
			w.setRespond(func(rw http.ResponseWriter, _ *http.Request) {
				_, _ = rw.Write([]byte(`{"data":[{"id":"re_1","charge_id":"ch_1","idempotency_key":"refund-applied"}]}`))
			})
		}, "shows another charge_id", 1},
		{"it calls itself an error", answer(`{"type":"error","data":[]}`), `"type"`, 1},
		{"an object that is an error", answer(`{"object":"error_list","data":[]}`), `"object"`, 1},
		{"its last page is another", answer(`{"data":[],"last":"/refunds?page=3"}`), `"last"`, 1},
		{"its count is in a header", answerWith("X-Total-Count", "1"), "X-Total-Count", 1},
		{"its next page is in a header", answerWith("X-Next-Page", "2"), "X-Next-Page", 1},
		{"a warning in a header", answerWith("Warning", `199 - "stale"`), "Warning", 1},
		{"a range in a header", answerWith("Content-Range", "items 0-0/5"), "Content-Range", 1},
		{"an error next to the list", answer(`{"data":[],"error":"index unavailable"}`), `"error"`, 1},
		{"the key was redacted in the log", func(w *world) { w.refund("x-[redacted]") }, "Idempotency-Key was redacted", 0},
		{"part of the target was redacted in the log", func(w *world) {
			w.intent("create_refund", `{"charge_id":"ch-[redacted]"}`, "POST", "http://api/x", "refund-x")
		}, "needs charge_id, which was redacted", 0},
		{"the call had no key", func(w *world) {
			w.intent("cancel_refund", `{"refund_id":"re_1"}`, "DELETE", "http://api/refunds/re_1", "")
		}, "no Idempotency-Key", 0},
		{"the tool is gone from the spec", func(w *world) {
			w.intent("issue_payout", `{}`, "POST", "http://api/payouts", "payout-1")
		}, "not a tool in this spec", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			tt.setup(w)
			got := w.run()
			if len(got) != 1 || got[0].Result != audit.ResultUnknown || !strings.Contains(got[0].Detail, tt.detail) {
				t.Fatalf("settled = %+v, want unknown with %q", got, tt.detail)
			}
			if len(w.seen()) != tt.lookups {
				t.Errorf("lookups = %v", w.seen())
			}
			// Still unknown, so the next run tries again.
			if pending, _ := Pending(audit.File(w.path)); len(pending) != 1 {
				t.Errorf("pending after an unknown = %d, want 1", len(pending))
			}
		})
	}
}

func TestCallsThatChangedNothingNeedNoLookup(t *testing.T) {
	w := newWorld(t)
	w.intent("list_charges", `{"limit":5}`, "GET", "http://api/charges?limit=5", "")
	w.intent("create_refund", `{"amount":"x","charge_id":"ch_1"}`, "", "", "") // invalid: no request was built
	got := w.run()
	if len(got) != 2 || got[0].Result != audit.ResultNotApplied || got[1].Result != audit.ResultNotApplied || len(w.seen()) != 0 {
		t.Errorf("settled = %+v, lookups = %v", got, w.seen())
	}
}

func TestTheAPIKeyStaysOutOfRecoveredRecords(t *testing.T) {
	w := newWorld(t)
	w.refund("refund-x")
	w.setRespond(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(403)
		_, _ = rw.Write([]byte("bad key " + r.Header.Get("Authorization")))
	})
	w.run()
	if data, _ := os.ReadFile(w.path); strings.Contains(string(data), apiKey) || !strings.Contains(string(data), "bad key Bearer "+audit.Marker) {
		t.Errorf("log = %s", data)
	}
}

func TestARecentCallIsStillFoundWhenItWasApplied(t *testing.T) {
	w := newWorld(t)
	w.rec.SettleAfter = 0
	w.refund("refund-applied")
	if got := w.run(); len(got) != 1 || got[0].Result != audit.ResultApplied {
		t.Errorf("settled = %+v", got)
	}
}

func TestWait(t *testing.T) {
	r := &Recoverer{}
	at := func(ago time.Duration) audit.Record {
		return audit.Record{Time: time.Now().Add(-ago).UTC().Format("2006-01-02T15:04:05.000Z")}
	}
	if got := r.wait(at(DefaultSettleAfter + time.Second)); got > 0 {
		t.Errorf("an old call still waits %s", got)
	}
	if got := r.wait(at(0)); got <= 0 {
		t.Error("a new call doesn't wait")
	}
	if got := r.wait(at(-24 * time.Hour)); got != DefaultSettleAfter {
		t.Errorf("a call from the future waits %s", got)
	}
}

// answerWith makes the API answer the lookup with an empty list and a header.
func answerWith(name, value string) func(*world) {
	return func(w *world) {
		w.refund("refund-x")
		w.setRespond(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set(name, value)
			_, _ = rw.Write([]byte(`[]`))
		})
	}
}

func TestHeadersThatLeaveAnEmptyListBelievable(t *testing.T) {
	for name, value := range map[string]string{"X-Total-Count": "0", "X-Next-Page": "", "X-Total-Pages": "1", "X-RateLimit-Next": "9", "Stripe-Account": "acct_2", "X-Nextjs-Cache": "HIT", "Content-Range": "items */0", "X-Has-More": "false"} {
		w := newWorld(t)
		answerWith(name, value)(w)
		if got := w.run(); len(got) != 1 || got[0].Result != audit.ResultNotApplied {
			t.Errorf("%s: %s: settled = %+v", name, value, got)
		}
	}
}

// shop makes the world's API one with a refund for each target, looked up
// by a call that takes the parameters in find.
func (w *world) shop(path, post, find, schema string) {
	w.t.Helper()
	key := `{"name":"Idempotency-Key","in":"header","schema":{"type":"string"}}`
	doc, err := openapi.Load([]byte(`{"openapi":"3.1.0","info":{"title":"Shop","version":"1"},"paths":{"`+path+`":{
		"get":{"operationId":"find","parameters":[`+find+`{"name":"idempotency_key","in":"query","schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}},
		"post":{"operationId":"refund","x-writgate-lookup":"find","parameters":[`+post+key+`],
			"requestBody":{"required":true,"content":{"application/json":{"schema":`+schema+`}}},"responses":{"201":{"description":"ok"}}}}}}`), openapi.Options{})
	if err != nil {
		w.t.Fatal(err)
	}
	if w.rec.Tools, _, err = tools.Build(doc); err != nil {
		w.t.Fatal(err)
	}
}

// What the API made has an id of its own, and it writes values its own way.
// Neither means that the key was used for something else.
func TestTheSameCallShownInAnotherWay(t *testing.T) {
	const id = `{"name":"id","in":"path","required":true,"schema":{"type":"string"}},`
	const schema = `{"type":"object","required":["amount","date","phone"],"properties":{"amount":{},"date":{"type":"string"},"phone":{"type":"string"},"total":{"type":"object"}}}`
	for name, tt := range map[string]struct{ args, item, want string }{
		"its own id":           {`"amount":5`, `"id":"re_9","amount":5`, audit.ResultApplied},
		"an amount in text":    {`"amount":"10"`, `"amount":"10.00"`, audit.ResultApplied},
		"a number as text":     {`"amount":10`, `"amount":"10.00"`, audit.ResultApplied},
		"text as a number":     {`"amount":"10.00"`, `"amount":10`, audit.ResultApplied},
		"a date with a time":   {`"date":"2026-12-25"`, `"date":"2026-12-25T00:00:00Z"`, audit.ResultApplied},
		"a time, rewritten":    {`"date":"2026-12-25T10:00:00Z"`, `"date":"2026-12-25T11:00:00.000+01:00"`, audit.ResultApplied},
		"a time without zone":  {`"date":"2026-12-25T10:00:00"`, `"date":"2026-12-25T10:00:00Z"`, audit.ResultApplied},
		"another time":         {`"date":"2026-12-25T10:00:00Z"`, `"date":"2026-12-25T10:00:00+01:00"`, audit.ResultUnknown},
		"a phone number":       {`"phone":"+44 20 7946 0000"`, `"phone":"+442079460000"`, audit.ResultApplied},
		"another amount":       {`"amount":3`, `"amount":"5.00"`, audit.ResultUnknown},
		"another text amount":  {`"amount":"3"`, `"amount":"5.00"`, audit.ResultUnknown},
		"another date":         {`"date":"2026-12-25"`, `"date":"2026-12-26T00:00:00Z"`, audit.ResultUnknown},
		"another phone number": {`"phone":"+44 1"`, `"phone":"+442"`, audit.ResultUnknown},
		"inside an object":     {`"total":{"value":3,"currency":"GBP"}`, `"total":{"value":5,"currency":"GBP"}`, audit.ResultUnknown},
	} {
		w := newWorld(t)
		w.shop("/charges/{id}/refunds", id, id, schema)
		w.intent("refund", `{"id":"ch_1","Idempotency-Key":"k1",`+tt.args+`}`, "POST", "http://x/charges/ch_1/refunds", "k1")
		w.setRespond(func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte(`[{"idempotency_key":"k1",` + tt.item + `}]`))
		})
		if got := w.run(); len(got) != 1 || got[0].Result != tt.want {
			t.Errorf("%s: settled = %+v", name, got)
		}
	}
}

// Finding nothing proves nothing when the lookup may have looked in another
// account than the call was made in.
func TestTheLookupLooksWhereTheCallWasMade(t *testing.T) {
	const (
		header = `{"name":"X-Account","in":"header","schema":{"type":"string"}},`
		lower  = `{"name":"x-account","in":"header","schema":{"type":"string"}},`
		query  = `{"name":"account","in":"query","schema":{"type":"string"}},`
		branch = `{"name":"branch","in":"query","schema":{"type":"string"}},`
		trace  = `{"name":"X-Request-Id","in":"header","schema":{"type":"string"}},`
		longer = `{"name":"account_id","in":"query","schema":{"type":"string"}},`
		schema = `{"type":"object","properties":{"amount":{"type":"integer"}}}`
	)
	many := ""
	for _, name := range []string{"p1", "p2", "p3", "p4"} {
		many += `{"name":"` + name + `","in":"query","schema":{"type":"string"}},`
	}
	for name, tt := range map[string]struct{ post, find, args, want, detail string }{
		"a header":                  {header, header, `"X-Account":"acct_2"`, audit.ResultApplied, ""},
		"a header, other capitals":  {header, lower, `"X-Account":"acct_2"`, audit.ResultApplied, ""},
		"a query parameter":         {query, query, `"account":"acct_2"`, audit.ResultApplied, ""},
		"a header it doesn't take":  {header, "", `"X-Account":"acct_2"`, audit.ResultUnknown, "doesn't take X-Account"},
		"two parameters":            {query + branch, query + branch, `"account":"acct_3","branch":"b"`, audit.ResultNotApplied, ""},
		"one of two parameters":     {query + branch, query + branch, `"account":"acct_2","branch":"b"`, audit.ResultApplied, ""},
		"four parameters":           {many, many, `"p1":"1","p2":"2","p3":"3","p4":"4"`, audit.ResultUnknown, "too many optional arguments"},
		"under another name":        {query, longer, `"account":"acct_2"`, audit.ResultUnknown, "takes account_id, which may be the account"},
		"masked in the log":         {header, header, `"X-Account":"[redacted]"`, audit.ResultUnknown, "wasn't given X-Account"},
		"found in spite of a doubt": {header + query, query, `"X-Account":"x","account":"acct_2"`, audit.ResultApplied, ""},
		"an unrelated filter":       {branch, `{"name":"branch_from","in":"query","schema":{"type":"string"}},`, `"branch":"b"`, audit.ResultNotApplied, ""},
		"a header about tracing":    {trace, "", `"X-Request-Id":"r1"`, audit.ResultNotApplied, ""},
		"nothing there either":      {query, query, `"account":"acct_3"`, audit.ResultNotApplied, ""},
	} {
		w := newWorld(t)
		w.shop("/refunds", tt.post, tt.find, schema)
		w.intent("refund", `{"amount":5,"Idempotency-Key":"k1",`+tt.args+`}`, "POST", "http://x/refunds", "k1")
		w.setRespond(func(rw http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Account") == "acct_2" || r.URL.Query().Get("account") == "acct_2" && r.URL.Query().Get("branch") == "" {
				_, _ = rw.Write([]byte(`[{"id":"re_1","idempotency_key":"k1"}]`))
				return
			}
			_, _ = rw.Write([]byte(`[]`))
		})
		if got := w.run(); len(got) != 1 || got[0].Result != tt.want || !strings.Contains(got[0].Detail, tt.detail) {
			t.Errorf("%s: settled = %+v", name, got)
		}
	}
}

// The spec can give a tool another name while a call is unsettled.
func TestARenamedToolIsStillRecovered(t *testing.T) {
	w := newWorld(t)
	w.intent("old_name", `{"Idempotency-Key":"refund-applied","amount":500,"charge_id":"ch_1"}`, "POST", "http://api/charges/ch_1/refunds", "refund-applied")
	if got := w.run(); len(got) != 1 || got[0].Result != audit.ResultApplied {
		t.Errorf("settled = %+v", got)
	}
}
