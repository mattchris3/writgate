package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/policy"
)

var anything = &policy.Policy{Allow: []string{"*"}}

// spec writes an OpenAPI file with one write, "pay", and its lookup.
// keyParam is the header that holds the key, or "" for none; body is the
// request body and extra goes on the operation.
func spec(t *testing.T, keyParam, body, extra string) string {
	t.Helper()
	params := ""
	if keyParam != "" {
		params = `"parameters":[{"name":"` + keyParam + `","in":"header","schema":{"type":"string"}}],`
	}
	doc := `{"openapi":"3.1.0","info":{"title":"Shop","version":"1"},"paths":{"/payments":{
		"get":{"operationId":"find","parameters":[{"name":"idempotency_key","in":"query","schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}},
		"post":{"operationId":"pay",` + extra + params + `"requestBody":` + body + `,"responses":{"201":{"description":"ok"}}}}}}`
	path := filepath.Join(t.TempDir(), "spec.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func body(schema string) string {
	return `{"required":true,"content":{"application/json":{"schema":` + schema + `}}}`
}

// An agent that tries again seldom sends the very same words. Whatever the
// API's description looks like, the retry must be recognised.
func TestARewordedRetryIsTheSameAction(t *testing.T) {
	const (
		fields = `"properties":{"amount":{"type":"number"},"currency":{"type":"string"},"reason":{"type":"string"},"note":{"type":"string"},"key":{"type":"string"},"idempotency_key":{"type":"string"},"price":{"type":"string"}}`
		plain  = `{"type":"object","required":["amount"],` + fields + `}`
		nested = `{"allOf":[` + plain + `]}`
	)
	long := strings.Repeat("x", audit.MaxArguments+100)
	const key = "Idempotency-Key"
	tests := []struct {
		name          string
		spec          string
		first, second string
	}{
		{"a reason added in a nested body", spec(t, key, body(nested), ""),
			`{"Idempotency-Key":"k1","body":{"amount":500}}`, `{"Idempotency-Key":"k2","body":{"amount":500,"reason":"duplicate"}}`},
		{"a long body and another way to write the amount", spec(t, key, body(nested), ""),
			`{"Idempotency-Key":"k1","body":{"amount":500,"note":"` + long + `"}}`, `{"Idempotency-Key":"k2","body":{"amount":500.0,"note":"` + long + `"}}`},
		{"a body the spec forgot to mark required", spec(t, key, strings.Replace(body(plain), `"required":true,`, "", 1), ""),
			`{"Idempotency-Key":"k1","amount":500}`, `{"Idempotency-Key":"k2","amount":500,"reason":"duplicate"}`},
		{"an amount in text", spec(t, key, body(`{"type":"object","required":["price"],`+fields+`}`), ""),
			`{"Idempotency-Key":"k1","price":"10.00"}`, `{"Idempotency-Key":"k2","price":"10.0"}`},
		{"a required reason, with the identity named", spec(t, key, body(`{"type":"object","required":["amount","reason"],`+fields+`}`), `"x-writgate-identity":["amount"],`),
			`{"Idempotency-Key":"k1","amount":500,"reason":"broken"}`, `{"Idempotency-Key":"k2","amount":500,"reason":"arrived broken"}`},
		{"an optional part of a required object", spec(t, key, body(`{"type":"object","required":["refund"],"properties":{"refund":`+plain+`}}`), ""),
			`{"Idempotency-Key":"k1","refund":{"amount":500}}`, `{"Idempotency-Key":"k2","refund":{"amount":500,"note":"again"}}`},
		{"a field inside an object, named", spec(t, key, body(`{"type":"object","properties":{"refund":{"type":"object",`+fields+`}}}`), `"x-writgate-identity":["refund.amount"],`),
			`{"Idempotency-Key":"k1","refund":{"amount":500}}`, `{"Idempotency-Key":"k2","refund":{"amount":500,"note":"again"}}`},
		{"a default typed out", spec(t, key, body(`{"type":"object","required":["amount"],"properties":{"amount":{"type":"number"},"currency":{"type":["string","null"],"default":"GBP"}}}`), `"x-writgate-identity":["amount","currency"],`),
			`{"Idempotency-Key":"k1","amount":500}`, `{"Idempotency-Key":"k2","amount":500,"currency":"GBP"}`},
		{"null for a default", spec(t, key, body(`{"type":"object","properties":{"amount":{"type":"number"},"currency":{"type":["string","null"],"default":"GBP"}}}`), ""),
			`{"Idempotency-Key":"k1","amount":500,"currency":"GBP"}`, `{"Idempotency-Key":"k2","amount":500,"currency":null}`},
		{"a body that is one of several", spec(t, key, body(`{"oneOf":[`+plain+`,{"type":"object","required":["amount","key"],`+fields+`}]}`), ""),
			`{"Idempotency-Key":"k1","body":{"amount":500}}`, `{"Idempotency-Key":"k2","body":{"amount":500,"reason":"again"}}`},
		{"a marked optional field with the value of a required one", spec(t, key, body(`{"type":"object","required":["amount","reason"],"properties":{"amount":{"type":"number"},"reason":{"type":"string"},"pass":{"type":"string","format":"password"}}}`), ""),
			`{"Idempotency-Key":"k1","amount":500,"reason":"ann@example.com","pass":"ann@example.com"}`, `{"Idempotency-Key":"k2","amount":500,"reason":"ann@example.com"}`},
		{"a note added inside a list", spec(t, key, body(`{"type":"object","required":["items"],"properties":{"items":{"type":"array","items":`+plain+`}}}`), ""),
			`{"Idempotency-Key":"k1","items":[{"amount":500},{"amount":7}]}`, `{"Idempotency-Key":"k2","items":[{"amount":500,"note":"gift"},{"amount":7.0}]}`},
		{"a field inside a list, named", spec(t, key, body(`{"type":"object","properties":{"items":{"type":"array","items":{"type":"object",`+fields+`}}}}`), `"x-writgate-identity":["items.amount"],`),
			`{"Idempotency-Key":"k1","items":[{"amount":500}]}`, `{"Idempotency-Key":"k2","items":[{"amount":500,"note":"gift"}]}`},
		{"an object with nothing but defaults", spec(t, key, body(`{"type":"object","required":["amount"],"properties":{"amount":{"type":"number"},"options":{"type":"object","properties":{"express":{"type":"boolean","default":false}}}}}`), `"x-writgate-identity":["amount","options"],`),
			`{"Idempotency-Key":"k1","amount":500}`, `{"Idempotency-Key":"k2","amount":500,"options":{"express":false}}`},
		{"the key in the body", spec(t, "", body(`{"type":"object","required":["amount","idempotency_key"],`+fields+`}`), ""),
			`{"idempotency_key":"k1","amount":500}`, `{"idempotency_key":"k2","amount":500}`},
		{"the key in another header", spec(t, "X-Idempotency-Key", body(plain), ""),
			`{"X-Idempotency-Key":"k1","amount":500}`, `{"X-Idempotency-Key":"k2","amount":500}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pay := func(a *audited, args string) *mcp.CallToolResult {
				res, err := a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "pay", Arguments: json.RawMessage(args)})
				if err != nil {
					t.Fatal(err)
				}
				return res
			}
			a := startAudited(t, anything, auditOpts{spec: tt.spec})
			a.setAPI(api(noResponse))
			pay(a, tt.first)
			a.setAPI(api(created))
			if res := pay(a, tt.second); !res.IsError || !strings.Contains(text(res), "k1") || a.writes() != 1 {
				t.Errorf("in memory: %.300s (writes %d)", text(res), a.writes())
			}
			_ = a.log.Close()
			pending := a.records(t)[:1]
			b := startAudited(t, anything, auditOpts{spec: tt.spec, path: a.path, unresolved: pending})
			b.setAPI(api(created))
			if res := pay(b, tt.second); !res.IsError || b.writes() != 0 {
				t.Errorf("from the log: %.300s (writes %d)", text(res), b.writes())
			}
			if res := pay(b, strings.NewReplacer("500", "501", "10.0", "10.1").Replace(tt.second)); res.IsError {
				t.Errorf("another amount is another action: %s", text(res))
			}
		})
	}
}

// When the spec leaves a gap in the protection, writgate says so at the start.
func TestUnprotectedWritesAreNamedAtStartup(t *testing.T) {
	const free = `{"type":"object","properties":{"amount":{"type":"number"}}}`
	for name, tt := range map[string]struct {
		spec, want string
		allow      []string
	}{
		"no key":        {spec(t, "", body(`{"type":"object","required":["amount"],"properties":{"amount":{"type":"number"}}}`), ""), "takes no Idempotency-Key", []string{"*"}},
		"no identity":   {spec(t, "Idempotency-Key", body(free), ""), "x-writgate-identity", []string{"*"}},
		"loose":         {spec(t, "Idempotency-Key", body(`{"allOf":[`+free+`]}`), `"x-writgate-lookup":"find",`), "x-writgate-identity", []string{"*"}},
		"loose in list": {spec(t, "Idempotency-Key", body(`{"type":"object","required":["items"],"properties":{"items":{"type":"array","items":`+free+`}}}`), `"x-writgate-lookup":"find",`), "x-writgate-identity", []string{"*"}},
		"not served":    {spec(t, "", body(free), ""), "", []string{"readonly"}},
		"no lookup":     {spec(t, "Idempotency-Key", body(free), `"x-writgate-identity":["amount"],`), "names no lookup", []string{"*"}},
		"named in spec": {spec(t, "Idempotency-Key", body(free), `"x-writgate-lookup":"find","x-writgate-identity":["amount"],`), "", []string{"*"}},
	} {
		var logs bytes.Buffer
		startAudited(t, &policy.Policy{Allow: tt.allow}, auditOpts{spec: tt.spec, logs: &logs})
		if got := logs.String(); !strings.Contains(got, tt.want) || (tt.want == "") == strings.Contains(got, "level=WARN") {
			t.Errorf("%s: logged %q, want %q", name, got, tt.want)
		}
	}
}

// Long after the first try the API may have forgotten the key, and would
// carry out a retry as a new call.
func TestALateRetryWithTheSameKeyIsLookedUpFirst(t *testing.T) {
	for _, tt := range []struct {
		name    string
		settle  time.Duration
		applied []string
		writes  int
	}{
		{"soon after, it is sent", time.Hour, []string{"refund-1"}, 2},
		{"later, and it happened", -1, []string{"refund-1"}, 1},
		{"later, and it didn't", -1, nil, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := startAudited(t, demo, auditOpts{settle: tt.settle})
			a.setAPI(api(noResponse))
			a.refund(t, "refund-1", nil)
			a.setAPI(api(created, tt.applied...))
			res := a.refund(t, "refund-1", nil)
			if a.writes() != tt.writes || res.IsError != (tt.writes == 1) {
				t.Errorf("result = %s (writes %d)", text(res), a.writes())
			}
			a.verified(t)
		})
	}
	t.Run("later, and the lookup fails", func(t *testing.T) {
		a := startAudited(t, demo, auditOpts{settle: -1})
		a.setAPI(noResponse)
		a.refund(t, "refund-1", nil)
		a.setAPI(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			created(w, r)
		})
		if res := a.refund(t, "refund-1", nil); res.IsError || a.writes() != 2 {
			t.Errorf("result = %s (writes %d)", text(res), a.writes())
		}
	})
}

// slow answers a write only once release is closed, and says when it came.
func slow(arrived chan<- struct{}, release <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		created(w, r)
	}
}

// lastResult waits for the outcome of the first call.
func (a *audited) lastResult(t *testing.T) string {
	t.Helper()
	for range 500 {
		for _, r := range a.records(t) {
			if r.Type == audit.TypeOutcome {
				return r.Result
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no outcome")
	return ""
}

// An agent that stops waiting never sees the result. If the log called the
// refund completed, nothing would stop a second one.
func TestACallNobodyWaitsForIsUnknown(t *testing.T) {
	t.Run("the HTTP client hangs up", func(t *testing.T) {
		for _, protocol := range []string{"", "2025-06-18", "2025-11-25"} {
			a, url := startHTTP(t)
			arrived, release := make(chan struct{}, 1), make(chan struct{})
			answer := sync.OnceFunc(func() { close(release) })
			t.Cleanup(answer) // before the API closes, or that waits for ever
			a.setAPI(api(slow(arrived, release), "refund-1"))
			ctx, hangUp := context.WithCancel(context.Background())
			gone := make(chan struct{})
			go func() {
				defer close(gone)
				msg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_refund","arguments":{"charge_id":"ch_1","Idempotency-Key":"refund-1"}}}`
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+MCPPath, strings.NewReader(msg))
				req.Header.Set("Authorization", "Bearer "+httpKey)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				req.Header.Set(callerHeader, "made up by the client")
				if protocol != "" {
					req.Header.Set("Mcp-Protocol-Version", protocol)
				}
				if resp, err := http.DefaultClient.Do(req); err == nil {
					_ = resp.Body.Close()
				}
			}()
			select {
			case <-arrived:
			case <-time.After(5 * time.Second):
				t.Fatalf("%q: the call never reached the API", protocol)
			}
			hangUp()
			<-gone
			result := a.lastResult(t)
			answer()
			if result != audit.ResultUnknown {
				t.Errorf("protocol %q: result = %s", protocol, result)
			}
			if res := a.refund(t, "refund-2", nil); !strings.Contains(text(res), "did reach the API") || a.writes() != 1 {
				t.Errorf("protocol %q: %s (writes %d)", protocol, text(res), a.writes())
			}
		}
	})
	t.Run("writgate is stopped", func(t *testing.T) {
		stop, cancel := context.WithCancel(context.Background())
		a := startAudited(t, demo, auditOpts{stop: stop})
		arrived, release := make(chan struct{}, 1), make(chan struct{})
		t.Cleanup(func() { close(release) })
		a.setAPI(slow(arrived, release))
		go func() {
			_, _ = a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_refund", Arguments: map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-1"}})
		}()
		<-arrived
		cancel()
		if result := a.lastResult(t); result != audit.ResultUnknown {
			t.Errorf("result = %s", result)
		}
	})
}

// A call that doesn't fit the schema can carry a secret where no field name
// says so.
func TestInvalidCallsWithSecretsAreNotLogged(t *testing.T) {
	const card = "4111111111111111"
	for _, p := range []*policy.Policy{anything, policy.Default()} {
		a := startAudited(t, p, auditOpts{spec: "testdata/cards.openapi.yaml"})
		for _, args := range []string{
			`{"card_token":"t","billing":"{\"cvv\":\"` + card + `\"}","card_number":"x"}`,
			`{"card_token":"t","card_number":` + card + `}`,
			`{"card_token":"t","card_number":"x","Card_Number":"` + card + `"}`,
			`{"card_token":"t","card_number":"x","amount":"` + card + `"}`,
		} {
			if _, err := a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "verify_card", Arguments: json.RawMessage(args)}); err != nil {
				t.Fatal(err)
			}
		}
		log := a.raw(t)
		if strings.Contains(log, "41111111") || strings.Contains(log, "4.111111") || strings.Count(log, "[not logged: ") != 4 || a.hits() != 0 {
			t.Errorf("log = %s", log)
		}
	}
}

func TestTheClientNameCannotCarryTheAPIKey(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	if _, err := a.srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "agent-" + apiKey, Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_charges"}); err != nil {
		t.Fatal(err)
	}
	if r := a.records(t)[0]; r.Client != "agent-"+audit.Marker+"/1" {
		t.Errorf("client = %q", r.Client)
	}
}

// A short secret can't be searched for, so the address in an error message
// must be the one that was masked.
func TestAShortSecretInTheAddressStaysOutOfErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.json")
	doc := `{"openapi":"3.1.0","info":{"title":"Pins","version":"1"},"paths":{"/pins/{pin}/prüfen":{"get":{"operationId":"check",
		"parameters":[{"name":"pin","in":"path","required":true,"schema":{"type":"string","format":"password"}}],"responses":{"200":{"description":"ok"}}}}}}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	a := startAudited(t, anything, auditOpts{spec: path})
	a.setAPI(noResponse)
	a.call(t, "check", map[string]any{"pin": "48151"})
	if log := a.raw(t); strings.Contains(log, "48151") || !strings.Contains(log, `"result":"unknown"`) {
		t.Errorf("log = %s", log)
	}
}

// Two customers who pay the same amount are not one customer who pays twice.
func TestAnotherCardIsAnotherAction(t *testing.T) {
	path := spec(t, "Idempotency-Key", body(`{"type":"object","required":["amount","card"],"properties":{"amount":{"type":"number"},"card":{"type":"string","format":"password"}}}`), "")
	pay := func(a *audited, key, card string) *mcp.CallToolResult {
		return a.call(t, "pay", map[string]any{"amount": 500, "card": card, "Idempotency-Key": key})
	}
	a := startAudited(t, anything, auditOpts{spec: path})
	a.setAPI(noResponse)
	pay(a, "k1", "4111111111111111")
	_ = a.log.Close()
	b := startAudited(t, anything, auditOpts{spec: path, path: a.path, unresolved: a.records(t)[:1]})
	b.setAPI(api(created))
	if res := pay(b, "k2", "4242424242424242"); res.IsError {
		t.Errorf("another card: %s", text(res))
	}
	if res := pay(b, "k3", "4111111111111111"); !res.IsError {
		t.Error("the same card was charged again")
	}
	if log := b.raw(t); strings.Contains(log, "41111111") {
		t.Errorf("log = %s", log)
	}
}

// Retries that arrive together must not each write down what became of the
// first try: a call has one result.
func TestRetriesAtTheSameMomentSettleACallOnce(t *testing.T) {
	for _, tt := range []struct {
		name, key string
		applied   []string
	}{
		{"with the first key, and it happened", "refund-1", []string{"refund-1"}},
		{"with the first key, and it didn't", "refund-1", nil},
		{"with a new key", "refund-2", []string{"refund-1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := startAudited(t, demo, auditOpts{settle: -1})
			a.setAPI(api(noResponse))
			a.refund(t, "refund-1", nil)
			answer := api(created, tt.applied...)
			a.setAPI(func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(50 * time.Millisecond) // so the others arrive
				answer(w, r)
			})
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() { a.refund(t, tt.key, nil) })
			}
			wg.Wait()
			if a.verified(t) != 0 { // also fails when the log reads as tampered with
				t.Error("still unknown")
			}
			recovered := 0
			for _, r := range a.records(t) {
				if r.Type == audit.TypeRecovered {
					recovered++
				}
			}
			if recovered != 1 {
				t.Errorf("%d recovered records", recovered)
			}
		})
	}
}

// When the API can't say what became of an old call, its key may be
// forgotten too, and a retry could be carried out as a new call.
func TestAnOldKeyIsNotTrustedWithoutALookup(t *testing.T) {
	old := func(age time.Duration) auditOpts {
		return auditOpts{unresolved: []audit.Record{{
			Seq: 7, Type: audit.TypeIntent, CallID: "old", Tool: "create_refund", Time: time.Now().Add(-age).UTC().Format(time.RFC3339),
			Arguments: json.RawMessage(`{"Idempotency-Key":"refund-1","charge_id":"ch_1"}`),
			Request:   &audit.Request{Method: "POST", URL: "http://x/charges/ch_1/refunds", IdempotencyKey: "refund-1"},
		}}}
	}
	down := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		created(w, r)
	}
	a := startAudited(t, demo, old(25*time.Hour))
	a.setAPI(down)
	if res := a.refund(t, "refund-1", nil); a.writes() != 0 || !strings.Contains(text(res), "audit settle") {
		t.Errorf("a day later: %s (writes %d)", text(res), a.writes())
	}
	a = startAudited(t, demo, old(time.Hour))
	a.setAPI(down)
	if res := a.refund(t, "refund-1", nil); res.IsError {
		t.Errorf("an hour later: %s", text(res))
	}
}

// Nothing can have happened at an API that was never reached.
func TestNoConnectionMeansNotSent(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	a.server.Close()
	res := a.refund(t, "refund-1", nil)
	if out := a.records(t)[1]; out.Result != audit.ResultNotSent || !strings.Contains(text(res), "Nothing was sent") {
		t.Errorf("outcome = %+v, result = %s", out, text(res))
	}
	if res := a.refund(t, "refund-2", nil); !strings.Contains(text(res), "Nothing was sent") {
		t.Errorf("the next try was refused: %s", text(res))
	}
}

// Over HTTP a client can also give up by saying so, in a request of its own.
func TestAnHTTPCancelNoticeStopsTheCall(t *testing.T) {
	post := func(url, agent, msg string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, url+MCPPath, strings.NewReader(msg))
		req.Header.Set("Authorization", "Bearer "+httpKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("User-Agent", agent)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return nil
		}
		_ = resp.Body.Close()
		return resp
	}
	const call = `{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"create_refund","arguments":{"charge_id":"%s","Idempotency-Key":"%s"}}}`
	for _, tt := range []struct {
		name  string
		calls [][2]string // User-Agent and id
		want  string
	}{
		{"its own call", [][2]string{{"one", "7"}}, audit.ResultUnknown},
		{"another id", [][2]string{{"one", `"7"`}}, audit.ResultCompleted},
		{"its own call, next to another client's", [][2]string{{"one", "7"}, {"two", "7"}}, audit.ResultUnknown},
		{"two other clients", [][2]string{{"two", "7"}, {"three", "7"}}, audit.ResultCompleted},
		{"one of two that can't be told apart", [][2]string{{"one", "7"}, {"one", "7"}}, audit.ResultCompleted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, url := startHTTP(t)
			arrived, release := make(chan struct{}, 2), make(chan struct{})
			answer := sync.OnceFunc(func() { close(release) })
			t.Cleanup(answer)
			a.setAPI(slow(arrived, release))
			var wg sync.WaitGroup
			for i, c := range tt.calls {
				ch := "ch_" + string(rune('1'+i))
				wg.Go(func() { post(url, c[0], fmt.Sprintf(call, c[1], ch, "k"+ch)) })
				<-arrived
			}
			if resp := post(url, "one", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`); resp != nil && resp.StatusCode != http.StatusAccepted {
				t.Errorf("status = %d", resp.StatusCode)
			}
			if tt.want == audit.ResultUnknown {
				a.lastResult(t) // before the others are answered
			}
			answer()
			wg.Wait()
			if got := a.lastResult(t); got != tt.want {
				t.Errorf("result = %s, want %s", got, tt.want)
			}
		})
	}
}

// While a call is unsettled the spec, the API key or a tool's name can
// change. What the log shows of the call then decides, and in doubt it
// blocks.
func TestAnUnsettledCallStillBlocksAfterAChange(t *testing.T) {
	const key = "Idempotency-Key"
	schema := func(required string) string {
		return body(`{"type":"object","required":` + required + `,"properties":{"charge":{"type":"string"},"amount":{"type":"number"},"reason":{"type":"string"},"email":{"type":"string","x-writgate-sensitive":true}}}`)
	}
	old := spec(t, key, schema(`["charge"]`), "")
	const first = `{"Idempotency-Key":"k1","charge":"ch_1","amount":500}`
	const second = `{"Idempotency-Key":"k2","charge":"ch_1","amount":500}`
	for _, tt := range []struct {
		name, spec, first, second string
		blocked                   bool
	}{
		{"the identity is named", spec(t, key, schema(`["charge"]`), `"x-writgate-identity":["charge","amount"],`), first, second, true},
		{"and another amount", spec(t, key, schema(`["charge"]`), `"x-writgate-identity":["charge","amount"],`), first, `{"Idempotency-Key":"k2","charge":"ch_1","amount":300}`, false},
		{"and another charge", spec(t, key, schema(`["charge"]`), `"x-writgate-identity":["charge","amount"],`), first, `{"Idempotency-Key":"k2","charge":"ch_2","amount":500}`, false},
		{"a field became required", spec(t, key, schema(`["charge","reason"]`), ""), first, `{"Idempotency-Key":"k2","charge":"ch_1","amount":500,"reason":"dup"}`, true},
		{"a masked field became required", spec(t, key, schema(`["charge","email"]`), ""),
			`{"Idempotency-Key":"k1","charge":"ch_1","email":"ann@example.com"}`, `{"Idempotency-Key":"k2","charge":"ch_1","email":"ann@example.com"}`, true},
		{"only the first shows a field", spec(t, key, schema(`["charge"]`), `"x-writgate-identity":["charge","reason"],`),
			`{"Idempotency-Key":"k1","charge":"ch_1","reason":"dup"}`, `{"Idempotency-Key":"k2","charge":"ch_1"}`, true},
		{"the first one's target is masked", spec(t, key, schema(`["charge"]`), `"x-writgate-identity":["charge","amount"],`),
			`{"Idempotency-Key":"k1","charge":"ann@example.com","email":"ann@example.com"}`, `{"Idempotency-Key":"k2","charge":"ann@example.com"}`, true},
		{"the tool was renamed", spec(t, key, schema(`["charge"]`), `"x-writgate-name":"pay",`), first, second, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := startAudited(t, anything, auditOpts{spec: old})
			a.setAPI(api(noResponse))
			a.pay(t, tt.first)
			_ = a.log.Close()
			intent := a.records(t)[0]
			if tt.name == "the tool was renamed" {
				intent.Tool = "old_name"
			}
			b := startAudited(t, anything, auditOpts{spec: tt.spec, path: a.path, unresolved: []audit.Record{intent}})
			b.setAPI(api(created))
			if res := b.pay(t, tt.second); res.IsError != tt.blocked || (b.writes() == 0) != tt.blocked {
				t.Errorf("result = %s (writes %d)", text(res), b.writes())
			}
		})
	}
}

func (a *audited) pay(t *testing.T, args string) *mcp.CallToolResult {
	t.Helper()
	res, err := a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "pay", Arguments: json.RawMessage(args)})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A key sent for a second action gets the first one's result, and if that
// request is lost nothing can tell the two apart.
func TestAKeyStandsForOneAction(t *testing.T) {
	refused := func(t *testing.T, a *audited, key string, more map[string]any, open bool) {
		t.Helper()
		before := a.writes()
		if res := a.refund(t, key, more); text(res) != KeyUsedMessage("create_refund", key, open) || a.writes() != before {
			t.Errorf("result = %s (writes %d, before %d)", text(res), a.writes(), before)
		}
	}
	other := map[string]any{"charge_id": "ch_2"}
	t.Run("after it was used, also over a restart", func(t *testing.T) {
		a := startAudited(t, demo, auditOpts{})
		a.setAPI(api(created))
		a.refund(t, "k1", nil)
		if res := a.refund(t, "k1", nil); res.IsError {
			t.Errorf("a repeat gets the first result again: %s", text(res))
		}
		refused(t, a, "k1", other, false)
		if recs := a.records(t); recs[len(recs)-1].Type != audit.TypeDenied || !strings.Contains(recs[len(recs)-1].Rule, "record 1") {
			t.Errorf("last record = %+v", recs[len(recs)-1])
		}
		_ = a.log.Close()
		a = restart(t, a)
		a.setAPI(api(created))
		refused(t, a, "k1", other, false)
		if res := a.refund(t, "k1", nil); res.IsError {
			t.Errorf("a repeat after a restart: %s", text(res))
		}
		a.verified(t)
	})
	t.Run("while its result is unknown", func(t *testing.T) {
		a := startAudited(t, demo, auditOpts{})
		a.setAPI(api(noResponse))
		a.refund(t, "k1", nil)
		refused(t, a, "k1", other, true)
		_ = a.log.Close()
		a = restart(t, a)
		refused(t, a, "k1", other, true)
		// Once a lookup found that it did happen, the refusal says so.
		a.setAPI(api(created, "k1"))
		a.refund(t, "k2", nil)
		refused(t, a, "k1", other, false)
	})
	t.Run("not when the API turned the call down", func(t *testing.T) {
		a := startAudited(t, demo, auditOpts{})
		a.setAPI(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) })
		a.refund(t, "k1", nil)
		a.setAPI(api(created))
		if res := a.refund(t, "k1", other); res.IsError {
			t.Errorf("result = %s", text(res))
		}
	})
	t.Run("not when the call turned out not to have happened", func(t *testing.T) {
		a := startAudited(t, demo, auditOpts{settle: -1})
		a.setAPI(api(noResponse))
		a.refund(t, "k1", nil)
		a.setAPI(api(created))
		if res := a.refund(t, "k2", nil); res.IsError { // looks k1 up
			t.Fatalf("result = %s", text(res))
		}
		if res := a.refund(t, "k1", other); res.IsError {
			t.Errorf("result = %s", text(res))
		}
	})
}

// Three lost tries with one key are one refund to the agent, so it is told
// once that it did happen, also over a restart.
func TestLostTriesWithOneKeyAreToldOnce(t *testing.T) {
	a := startAudited(t, demo, auditOpts{notice: -1, settle: -1})
	// The lookup fails at first, so each try goes out.
	down := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		noResponse(w, r)
	}
	a.setAPI(down)
	for range 3 {
		a.refund(t, "k1", nil)
	}
	if n := a.verified(t); n != 3 {
		t.Fatalf("%d calls with an unknown result, want 3", n)
	}
	a.setAPI(api(created, "k1"))
	if res := a.refund(t, "k2", nil); !strings.Contains(text(res), "did reach the API") {
		t.Fatalf("result = %s", text(res))
	}
	log := a.raw(t)
	if res := a.refund(t, "k2", nil); res.IsError {
		t.Errorf("told already: %s", text(res))
	}
	a.verified(t)
	_ = a.log.Close()

	// Recovery at startup finds the other two.
	if err := os.WriteFile(a.path, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	sink, err := audit.OpenFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	next, err := audit.New(sink, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range a.records(t) {
		if u.Type == audit.TypeIntent && u.Seq != 1 {
			if _, err := next.Append(&audit.Record{Type: audit.TypeRecovered, CallID: u.CallID, IntentSeq: u.Seq, Tool: u.Tool, Result: audit.ResultApplied, Request: u.Request}, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = next.Close()
	b := restart(t, a)
	b.setAPI(api(created, "k1"))
	if res := b.refund(t, "k2", nil); res.IsError {
		t.Errorf("told before the restart: %s", text(res))
	}
}

// A name typed where an id belongs is not marked, and must not stay in a
// log nobody can edit.
func TestInvalidArgumentsAreNotLogged(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	for _, args := range []string{
		`{"charge_id":"ch_1","amount":"Jane Smith"}`,
		`{"charge_id":"ch_1","counterparty":"Jane Smith"}`,
		`{"charge_id":"ch_1","Jane Smith":1}`,
	} {
		if _, err := a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_refund", Arguments: json.RawMessage(args)}); err != nil {
			t.Fatal(err)
		}
	}
	if log := a.raw(t); strings.Contains(log, "Jane") || !strings.Contains(log, "2 arguments, of which it has: amount, charge_id]") || a.hits() != 0 {
		t.Errorf("log = %s", log)
	}
}

// What is masked in the arguments must not be readable elsewhere.
func TestMaskedTextStaysOutOfTheURLAndTheKey(t *testing.T) {
	const doc = `{"openapi":"3.1.0","info":{"title":"T","version":"1"},"paths":{"/search":{"get":{"operationId":"search",
		"parameters":[{"name":"query","in":"query","schema":{"type":"string"}}],
		"responses":{"200":{"description":"ok","content":{"*/*":{"schema":{"type":"object","properties":{"email":{"type":"string","x-writgate-sensitive":true}}}}}}}}}}}`
	path := filepath.Join(t.TempDir(), "spec.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	a := startAudited(t, anything, auditOpts{spec: path})
	a.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"email":"bob@example.com","note":"searched for ann@example.com"}`))
	})
	a.call(t, "search", map[string]any{"query": "email:'ann@example.com' active"})
	for _, left := range []string{"ann@", "ann%40", "bob@"} {
		if log := a.raw(t); strings.Contains(log, left) {
			t.Errorf("%s is in the log: %s", left, log)
		}
	}
}

func TestARedirectAnswersAWriteWithNothingSure(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	a.setAPI(api(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/refunds/re_1")
		w.WriteHeader(http.StatusSeeOther)
	}, "k1"))
	a.refund(t, "k1", nil)
	if got := a.lastResult(t); got != audit.ResultUnknown {
		t.Errorf("result = %s", got)
	}
	if res := a.refund(t, "k2", nil); !strings.Contains(text(res), "did reach the API") || a.writes() != 1 {
		t.Errorf("a new key: %s (writes %d)", text(res), a.writes())
	}
}

// Masking free text must not hide the names of arguments, which recovery
// needs, nor ordinary words.
func TestMaskingFreeTextLeavesTheRestReadable(t *testing.T) {
	path := spec(t, "Idempotency-Key", body(`{"type":"object","required":["customer_id"],"properties":{"customer_id":{"type":"string"},"reason":{"type":"string"},"name":{"type":"string","x-writgate-sensitive":true}}}`), "")
	a := startAudited(t, anything, auditOpts{spec: path})
	a.pay(t, `{"Idempotency-Key":"customer-7","customer_id":"cus_customer","reason":"wrong name: customer_id mixed up"}`)
	got := a.records(t)[0]
	if want := `{"Idempotency-Key":"customer-7","customer_id":"cus_customer","reason":"[redacted]"}`; string(got.Arguments) != want || got.Request.IdempotencyKey != "customer-7" {
		t.Errorf("arguments = %s, key %s, want %s", got.Arguments, got.Request.IdempotencyKey, want)
	}
}

// A value too short to search for is still left out of the URL.
func TestShortMaskedTextStaysOutOfTheURL(t *testing.T) {
	const doc = `{"openapi":"3.1.0","info":{"title":"T","version":"1"},"paths":{"/search":{"get":{"operationId":"search",
		"parameters":[{"name":"query","in":"query","schema":{"type":"string"}},{"name":"pin","in":"query","x-writgate-sensitive":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}`
	path := filepath.Join(t.TempDir(), "spec.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	a := startAudited(t, anything, auditOpts{spec: path})
	a.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"note":"nothing for Annabel Smithson here, nor for Robertson"}`))
	})
	a.call(t, "search", map[string]any{"query": `pin:"Annabel Smithson" status:open`})
	if log := a.raw(t); strings.Contains(log, "Annabel") {
		t.Errorf("log = %s", log)
	}
	before := len(a.raw(t))
	a.call(t, "search", map[string]any{"query": `pin:Robertson status:open`})
	if log := a.raw(t)[before:]; strings.Contains(log, "Robertson") {
		t.Errorf("log = %s", log)
	}
	a.call(t, "search", map[string]any{"query": "pin:Zed"})
	a.call(t, "search", map[string]any{"query": `{"pin":"Zed"}`})
	if log := a.raw(t); strings.Contains(log, "Zed") {
		t.Errorf("log = %s", log)
	}
}
