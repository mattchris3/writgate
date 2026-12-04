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
	w.rec = &Recoverer{Client: client, Tools: ts, Log: w.log, Secrets: []string{apiKey}}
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
	pending, err := Pending(w.path)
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
			if pending, _ := Pending(w.path); len(pending) != 1 {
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
