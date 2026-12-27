package upstream

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/openapi"
	"github.com/mattchris3/writgate/internal/tools"
)

const apiKey = "sk_test_secret"

// The real payments API spec, so these tests track the demo target.
func paymentTools(t *testing.T) map[string]*tools.Tool {
	t.Helper()
	doc, err := openapi.LoadFile("../../examples/payments-api/openapi.json", openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, _, err := tools.Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]*tools.Tool{}
	for _, tl := range ts {
		m[tl.Name()] = tl
	}
	return m
}

type seen struct {
	method, path, rawQuery string
	header                 http.Header
	body                   string
}

// recorder is a fake upstream that records each request and replies with
// a fixed status and body.
type recorder struct {
	mu     sync.Mutex
	calls  []seen
	status int
	body   string
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.calls = append(r.calls, seen{req.Method, req.URL.EscapedPath(), req.URL.RawQuery, req.Header.Clone(), string(b)})
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(r.status)
	_, _ = io.WriteString(w, r.body)
}

func setup(t *testing.T, status int, body string, basePath string) (*recorder, *Client) {
	t.Helper()
	rec := &recorder{status: status, body: body}
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+basePath, Options{APIKey: apiKey, UserAgent: "writgate/test"})
	if err != nil {
		t.Fatal(err)
	}
	return rec, c
}

func text(t *testing.T, r *mcp.CallToolResult) string {
	t.Helper()
	if len(r.Content) != 1 {
		t.Fatalf("got %d content items", len(r.Content))
	}
	return r.Content[0].(*mcp.TextContent).Text
}

func TestCreateRefundRequest(t *testing.T) {
	ts := paymentTools(t)
	rec, c := setup(t, 201, `{"id":"re_1","status":"pending"}`, "")

	res := c.Call(context.Background(), ts["create_refund"], json.RawMessage(
		`{"charge_id":"ch_a b","amount":12345678901234567,"reason":"duplicate","Idempotency-Key":"k-1"}`))
	if res.IsError {
		t.Fatalf("unexpected error: %s", text(t, res))
	}
	if len(rec.calls) != 1 {
		t.Fatalf("upstream saw %d calls", len(rec.calls))
	}
	got := rec.calls[0]
	if got.method != "POST" || got.path != "/charges/ch_a%20b/refunds" {
		t.Errorf("call = %s %s", got.method, got.path)
	}
	if got.header.Get("Authorization") != "Bearer "+apiKey {
		t.Errorf("Authorization = %q", got.header.Get("Authorization"))
	}
	if got.header.Get("Idempotency-Key") != "k-1" || got.header.Get("User-Agent") != "writgate/test" {
		t.Errorf("headers = %v", got.header)
	}
	// Body fields only, with the large integer kept exact.
	want := `{"amount":12345678901234567,"reason":"duplicate"}`
	if got.body != want {
		t.Errorf("body = %s, want %s", got.body, want)
	}
	if res.StructuredContent == nil {
		t.Error("expected structuredContent, since the answer is an object")
	}
}

// A refund of everything gives no body field, and the API still needs a body.
func TestARequiredBodyIsSentWithoutFields(t *testing.T) {
	ts := paymentTools(t)
	rec, c := setup(t, 201, `{"id":"re_1"}`, "")
	if res := c.Call(context.Background(), ts["create_refund"], json.RawMessage(`{"charge_id":"ch_1","Idempotency-Key":"k-1"}`)); res.IsError {
		t.Fatal(text(t, res))
	}
	if got := rec.calls[0]; got.body != "{}" || got.header.Get("Content-Type") != "application/json" {
		t.Errorf("body = %q, headers = %v", got.body, got.header)
	}
}

func TestQueryAndBasePath(t *testing.T) {
	ts := paymentTools(t)
	rec, c := setup(t, 200, `{"data":[],"has_more":false}`, "/v1/")

	res := c.Call(context.Background(), ts["list_charges"], json.RawMessage(`{"customer_id":"cus 42","limit":5}`))
	if res.IsError {
		t.Fatal(text(t, res))
	}
	got := rec.calls[0]
	if got.path != "/v1/charges" {
		t.Errorf("path = %s", got.path)
	}
	if got.rawQuery != "customer_id=cus+42&limit=5" {
		t.Errorf("query = %s", got.rawQuery)
	}
	if got.body != "" || got.header.Get("Content-Type") != "" {
		t.Errorf("GET sent a body: %q", got.body)
	}
}

func TestInvalidArgumentsAreNotSent(t *testing.T) {
	ts := paymentTools(t)
	rec, c := setup(t, 201, `{}`, "")
	cases := map[string]string{
		"not an object":        `[1,2]`,
		"missing required":     `{"amount":100}`,
		"wrong type":           `{"amount":"100","customer_id":"cus_1","Idempotency-Key":"k"}`,
		"smuggled auth header": `{"amount":100,"customer_id":"cus_1","Idempotency-Key":"k","Authorization":"Bearer x"}`,
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			res := c.Call(context.Background(), ts["create_charge"], json.RawMessage(args))
			if !res.IsError || !strings.HasPrefix(text(t, res), "Invalid arguments, request not sent") {
				t.Errorf("result = %+v", res)
			}
		})
	}
	if len(rec.calls) != 0 {
		t.Errorf("upstream saw %d calls, want none", len(rec.calls))
	}
}

func TestResults(t *testing.T) {
	ts := paymentTools(t)
	tests := []struct {
		name     string
		tool     string
		args     string
		status   int
		body     string
		isError  bool
		wantText string
	}{
		{"204", "cancel_refund", `{"refund_id":"re_1"}`, 204, "", false,
			"HTTP 204 No Content from DELETE /refunds/re_1 (no body)"},
		{"404", "get_charge", `{"charge_id":"ch_x"}`, 404, `{"detail":"No charge with id ch_x."}`, true,
			`HTTP 404 Not Found from GET /charges/ch_x: {"detail":"No charge with id ch_x."}`},
		{"409", "create_refund", `{"charge_id":"ch_1","Idempotency-Key":"k"}`, 409, `{"detail":"too much"}`, true,
			`HTTP 409 Conflict from POST /charges/ch_1/refunds: {"detail":"too much"}`},
		{"422 flattened", "list_charges", `{}`, 422,
			`{"detail":[{"loc":["query","limit"],"msg":"too small","type":"x"},{"loc":["query","status"],"msg":"bad","type":"y"}]}`, true,
			"HTTP 422 Unprocessable Entity from GET /charges: query.limit: too small; query.status: bad"},
		{"500 no body", "list_charges", `{}`, 500, "", true,
			"HTTP 500 Internal Server Error from GET /charges"},
		{"write with a gateway timeout", "create_refund", `{"charge_id":"ch_1","Idempotency-Key":"k"}`, 504, "late", true,
			"HTTP 504 Gateway Timeout from POST /charges/ch_1/refunds: late\n" + unknownAdvice},
		{"redirect not followed", "list_charges", `{}`, 302, "", true,
			"HTTP 302 Found from GET /charges"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, c := setup(t, tt.status, tt.body, "")
			res := c.Call(context.Background(), ts[tt.tool], json.RawMessage(tt.args))
			if res.IsError != tt.isError || text(t, res) != tt.wantText {
				t.Errorf("got isError=%v %q\nwant isError=%v %q", res.IsError, text(t, res), tt.isError, tt.wantText)
			}
		})
	}
}

func TestUnreachable(t *testing.T) {
	ts := paymentTools(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close() // nothing listens there now
	c, err := New(addr, Options{APIKey: apiKey})
	if err != nil {
		t.Fatal(err)
	}
	res := c.Call(context.Background(), ts["create_refund"], json.RawMessage(`{"charge_id":"ch_1","Idempotency-Key":"k"}`))
	msg := text(t, res)
	if !res.IsError || !strings.HasPrefix(msg, "Could not connect to the API for POST /charges/ch_1/refunds") || !strings.HasSuffix(msg, "Nothing was sent.") {
		t.Errorf("result = %q", msg)
	}
	if strings.Contains(msg, apiKey) {
		t.Error("the API key leaked into the error")
	}
}

func TestPreparedHoldsNoCredentials(t *testing.T) {
	ts := paymentTools(t)
	_, c := setup(t, 201, `{}`, "")
	p, errRes := c.Prepare(ts["create_charge"], json.RawMessage(`{"amount":100,"customer_id":"cus_1","Idempotency-Key":"k-9"}`))
	if errRes != nil {
		t.Fatal(text(t, errRes))
	}
	if p.IdempotencyKey != "k-9" {
		t.Errorf("IdempotencyKey = %q", p.IdempotencyKey)
	}
	b, _ := json.Marshal(p.Header)
	if strings.Contains(string(b)+p.URL, apiKey) || p.Header.Get("Authorization") != "" {
		t.Errorf("prepared request carries credentials: %s %s", p.URL, b)
	}
}

func TestNewRejectsBadURLs(t *testing.T) {
	for _, u := range []string{"", "localhost:8000", "ftp://x", "https://user:pass@api.example.com"} {
		if _, err := New(u, Options{}); err == nil {
			t.Errorf("New(%q) succeeded", u)
		}
	}
}

// The policy allowed one operation. A path argument must not turn the
// request into another one, whatever decodes it on the way.
func TestPathArgumentsCannotChangeTheOperation(t *testing.T) {
	ts := paymentTools(t)
	rec, c := setup(t, 200, `{}`, "")
	for _, id := range []string{
		"", " ", ".", "..", " .. ", "/", "ch_1/refunds", `ch_1\refunds`, "../refunds/re_1",
		"ch_1%2Frefunds", "ch_1%2frefunds", "ch_1%252Frefunds", "ch_1%5Crefunds", "%2e%2e", "%2E.", "%252e%252e",
		"..;", "..;x=1", ";x", "%2e%2e%3b", "ch_1\n", "ch_1%00", "ch_1\x7f", "ch_100%/x",
	} {
		args, _ := json.Marshal(map[string]any{"charge_id": id})
		res := c.Call(context.Background(), ts["get_charge"], args)
		if !res.IsError || !strings.HasPrefix(text(t, res), "Invalid arguments, request not sent: charge_id must not") {
			t.Errorf("%q: result = %q", id, text(t, res))
		}
	}
	if len(rec.calls) != 0 {
		t.Fatalf("upstream saw %+v", rec.calls)
	}
	for _, id := range []string{"ch_1", "ch 1", "a.b", "...", "..a", "v1.2;x", "50%", "é", "a%20b", "ch_1?x=1", "ch_1#x"} {
		args, _ := json.Marshal(map[string]any{"charge_id": id})
		if res := c.Call(context.Background(), ts["get_charge"], args); res.IsError {
			t.Errorf("%q was refused: %s", id, text(t, res))
		}
	}
}

func TestOversizedURLAndHeaderAreNotSent(t *testing.T) {
	ts := paymentTools(t)
	rec, c := setup(t, 200, `{}`, "")
	for tool, args := range map[string]map[string]any{
		"get_charge":    {"charge_id": strings.Repeat("a", MaxURL)},
		"create_refund": {"charge_id": "ch_1", "Idempotency-Key": strings.Repeat("k", MaxHeader+1)},
	} {
		raw, _ := json.Marshal(args)
		if res := c.Call(context.Background(), ts[tool], raw); !res.IsError || !strings.Contains(text(t, res), "request not sent") {
			t.Errorf("%s: %.80s", tool, text(t, res))
		}
	}
	if len(rec.calls) != 0 {
		t.Errorf("upstream saw %d calls", len(rec.calls))
	}
}

// HTTP drops spaces around a header value, so recovery would look for
// another key than the API stored.
func TestHeadersArriveAsGivenOrNotAtAll(t *testing.T) {
	ts := paymentTools(t)
	rec, c := setup(t, 200, `{}`, "")
	for _, key := range []string{" k", "k ", "\tk", "k\t", " ", "k\nX: y", "k\r", "k\x00", "k\x7f", "ké", "退款-1", "k\u00a0"} {
		raw, _ := json.Marshal(map[string]any{"charge_id": "ch_1", "Idempotency-Key": key})
		if res := c.Call(context.Background(), ts["create_refund"], raw); !strings.Contains(text(t, res), "request not sent") {
			t.Errorf("%q: %.80s", key, text(t, res))
		}
	}
	if len(rec.calls) != 0 {
		t.Errorf("upstream saw %d calls", len(rec.calls))
	}
	for _, key := range []string{"k 1", "a+b&c=%20"} {
		raw, _ := json.Marshal(map[string]any{"charge_id": "ch_1", "Idempotency-Key": key})
		if res := c.Call(context.Background(), ts["create_refund"], raw); res.IsError {
			t.Errorf("%q: %.80s", key, text(t, res))
		}
	}
}

// An API that repeats the request in its answer must not hand the key to
// the agent.
func TestAPIKeyIsRemovedFromResults(t *testing.T) {
	const key = "sk/live+a&b=123"
	ts := paymentTools(t)
	for _, status := range []int{200, 400, 422, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": r.Header.Get("Authorization"),
				"url":  "https://x/?key=" + url.QueryEscape(key),
				"json": json.RawMessage(`"sk/live\u002ba\u0026b\u003d123"`),
				"data": []any{},
			})
		}))
		c, err := New(srv.URL, Options{APIKey: key})
		if err != nil {
			t.Fatal(err)
		}
		res := c.Call(context.Background(), ts["list_charges"], nil)
		srv.Close()
		all, _ := json.Marshal(res)
		got := text(t, res) + string(all)
		if strings.Contains(got, "live") || !strings.Contains(got, Redacted) {
			t.Errorf("%d: %s", status, got)
		}
	}
}

func TestAnAPIKeyThatCannotBeSentIsRefused(t *testing.T) {
	for _, key := range []string{"sk_live_1\n", " sk_live_1", "sk live", "sk_é"} {
		if _, err := New("http://x", Options{APIKey: key}); err == nil {
			t.Errorf("%q was accepted", key)
		}
	}
}

// A path value a server would decode again, ignoring what it can't read,
// must not reach another path either.
func TestABrokenPercentDoesNotHideASlash(t *testing.T) {
	ts := paymentTools(t)
	rec, c := setup(t, 200, `{}`, "")
	for _, id := range []string{"x%2F..%2Fcustomers%3F%zz", "%zz%2f", "a%%2fb", "%252f%"} {
		raw, _ := json.Marshal(map[string]any{"charge_id": id, "Idempotency-Key": "k"})
		if res := c.Call(context.Background(), ts["create_refund"], raw); !res.IsError {
			t.Errorf("%q was sent", id)
		}
	}
	if len(rec.calls) != 0 {
		t.Errorf("upstream saw %d calls", len(rec.calls))
	}
}

// Two ids that differ above 2^53 must not become one on the way back.
func TestLongIDsKeepEveryDigit(t *testing.T) {
	ts := paymentTools(t)
	_, c := setup(t, 200, `{"id":9007199254740993,"amount":12345678901234567890}`, "")
	res := c.Call(context.Background(), ts["get_charge"], json.RawMessage(`{"charge_id":"ch_1"}`))
	all, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(all), "9007199254740993") || !strings.Contains(string(all), "12345678901234567890") {
		t.Errorf("structuredContent = %s", all)
	}
}

// structuredContent must be an object, and a client drops an answer it can't
// fit in there.
func TestOnlyAnObjectIsStructured(t *testing.T) {
	ts := paymentTools(t)
	for body, want := range map[string]bool{`{"job":"j1"}`: true, `{}`: true, `[{"id":"re_1"}]`: false, `"done"`: false, `null`: false, `7`: false, `<p>`: false, "": false} {
		_, c := setup(t, 202, body, "")
		res := c.Call(context.Background(), ts["create_refund"], json.RawMessage(`{"charge_id":"ch_1","Idempotency-Key":"k"}`))
		if res.IsError || (res.StructuredContent != nil) != want {
			t.Errorf("%s: %s, structured %v", body, text(t, res), res.StructuredContent)
		}
	}
}
