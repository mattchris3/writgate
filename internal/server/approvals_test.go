package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/policy"
	"github.com/mattchris3/writgate/internal/recovery"
)

const (
	matthewKey = "matthew-key-0123456789"
	annaKey    = "anna-key-0123456789"
)

var asking = &policy.Policy{Allow: []string{"readonly"}, Ask: []string{"create_*"}, Digest: "sha256:asking"}

// office is a writgate with an ask list, and the address people approve at.
type office struct {
	*audited
	approvals *Approvals
	url       string
}

func startOffice(t *testing.T, o auditOpts, expiry time.Duration) *office {
	t.Helper()
	o.approvals = NewApprovals(expiry)
	a := startAudited(t, asking, o)
	h, err := o.approvals.Handler([]NamedKey{{"matthew", matthewKey}, {"anna", annaKey}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return &office{audited: a, approvals: o.approvals, url: ts.URL + ApprovalsPath}
}

func (o *office) http(t *testing.T, key, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, o.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, out
}

func refund(key string, amount int) map[string]any {
	return map[string]any{"charge_id": "ch_1", "amount": amount, "Idempotency-Key": key}
}

// ask makes a call that is held, and returns its approval number.
func (o *office) ask(t *testing.T, args map[string]any) string {
	t.Helper()
	res := o.call(t, "create_refund", args)
	s, _ := res.StructuredContent.(map[string]any)
	id, _ := s["approval_id"].(string)
	if res.IsError || s["status"] != "waiting" || id == "" || !strings.Contains(text(res), id) || !strings.Contains(text(res), "not happened yet") {
		t.Fatalf("held call answered: %s (%v)", text(res), res.StructuredContent)
	}
	return id
}

func (o *office) status(t *testing.T, id string) *mcp.CallToolResult {
	t.Helper()
	return o.call(t, ApprovalTool, map[string]any{"approval_id": id})
}

func (o *office) verify(t *testing.T) *audit.Report {
	t.Helper()
	rep, err := audit.Verify(strings.NewReader(o.raw(t)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() {
		t.Fatalf("the log doesn't verify: %v\n%s", rep.Problems, o.raw(t))
	}
	return rep
}

func types(recs []audit.Record) string {
	var out []string
	for _, r := range recs {
		s := r.Type
		if r.Type == audit.TypeDecided {
			s += ":" + r.Result
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func TestAHeldCallIsSentOnceAfterApproval(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	if res := o.status(t, id); !strings.Contains(text(res), "Waiting for a person") {
		t.Errorf("status = %s", text(res))
	}
	code, v := o.http(t, matthewKey, "GET", "/"+id, "")
	req, _ := v["request"].(map[string]any)
	body, _ := json.Marshal(req["body"])
	if code != 200 || v["status"] != "waiting" || req["method"] != "POST" || !strings.HasSuffix(req["url"].(string), "/charges/ch_1/refunds") ||
		string(body) != `{"amount":500}` || req["headers"].(map[string]any)["Idempotency-Key"] != "k1" {
		t.Errorf("the person sees %d %v", code, v)
	}
	if strings.Contains(fmt.Sprint(v), apiKey) {
		t.Error("the person is shown the API key")
	}
	if o.hits() != 0 {
		t.Fatalf("%d requests reached the API before the approval", o.hits())
	}

	if code, v := o.http(t, matthewKey, "POST", "/"+id+"/approve", ""); code != 200 || v["status"] != "sent" || v["by"] != "matthew" {
		t.Errorf("approve = %d %v", code, v)
	}
	if o.hits() != 1 || o.seen[0] != `POST /charges/ch_1/refunds {"amount":500}` {
		t.Errorf("the API got %v", o.seen)
	}
	if res := o.status(t, id); res.IsError || !strings.Contains(text(res), `"id":"re_1"`) {
		t.Errorf("result = %s", text(res))
	}
	// Neither a second approval nor the same call again sends it again.
	if code, _ := o.http(t, annaKey, "POST", "/"+id+"/approve", ""); code != 409 {
		t.Errorf("second approval = %d", code)
	}
	if res := o.call(t, "create_refund", refund("k1", 500)); !strings.Contains(text(res), `"id":"re_1"`) {
		t.Errorf("the same call again = %s", text(res))
	}
	if o.hits() != 1 {
		t.Errorf("the API got %v", o.seen)
	}

	recs := o.records(t)
	if types(recs) != "held decided:approved intent outcome denied" || !strings.Contains(recs[4].Rule, "record 1") {
		t.Fatalf("records: %s", types(recs))
	}
	for _, r := range recs[:4] {
		if r.CallID != id {
			t.Errorf("record %d has number %s, want %s", r.Seq, r.CallID, id)
		}
	}
	if recs[0].Rule != "ask create_*" || recs[0].Expires == "" || recs[1].By != "matthew" || recs[1].HeldSeq != 1 || recs[2].HeldSeq != 1 {
		t.Errorf("records:\n%s", o.raw(t))
	}
	if rep := o.verify(t); len(rep.Approvals) != 1 || !rep.Approvals[0].Sent || rep.Approvals[0].Status != 200 {
		t.Errorf("approvals = %+v", rep.Approvals)
	}
}

func TestManyApprovalsAtTheSameMomentSendOnce(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := range 20 {
		wg.Go(func() {
			key := matthewKey
			if i%2 == 0 {
				key = annaKey
			}
			code, _ := o.http(t, key, "POST", "/"+id+"/approve", "")
			mu.Lock()
			codes[code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if o.hits() != 1 || codes[200] != 1 || codes[409] != 19 {
		t.Errorf("hits = %d, codes = %v", o.hits(), codes)
	}
	o.verify(t)
}

func TestTheSameCallAtTheSameMomentIsHeldOnce(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	var wg sync.WaitGroup
	ids := make([]string, 20)
	for i := range ids {
		wg.Go(func() { ids[i] = o.ask(t, refund(fmt.Sprintf("k%d", i%2), 500)) })
	}
	wg.Wait()
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("numbers = %v", ids)
		}
	}
	if got := types(o.records(t)); got != "held"+strings.Repeat(" denied", len(ids)-1) {
		t.Errorf("records: %s", got)
	}
}

func TestOnlyAnApproversKeyDecides(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	for _, key := range []string{"", httpKey, apiKey, matthewKey + "x", "matthew"} {
		for _, c := range [][2]string{{"GET", ""}, {"GET", "/" + id}, {"POST", "/" + id + "/approve"}, {"POST", "/" + id + "/reject"}} {
			if code, v := o.http(t, key, c[0], c[1], ""); code != 401 || strings.Contains(fmt.Sprint(v), id) {
				t.Errorf("%s %s with key %q = %d %v", c[0], c[1], key, code, v)
			}
		}
	}
	// The agent's address doesn't have the approvals, whatever the key.
	h, err := HTTPHandler(o.srv, []NamedKey{{Key: httpKey}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{httpKey, matthewKey} {
		r := httptest.NewRequest("POST", ApprovalsPath+"/"+id+"/approve", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Errorf("the agent's address answered %d", w.Code)
		}
	}
	// Nor is there a tool that decides or lists.
	for _, name := range listed(t, o.session) {
		if strings.Contains(name, "approv") && name != ApprovalTool {
			t.Errorf("tool %s", name)
		}
	}
	if o.hits() != 0 || types(o.records(t)) != "held" {
		t.Errorf("hits = %d, records: %s", o.hits(), types(o.records(t)))
	}
}

func TestThePersonSeesWhatWasLeftOut(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	for _, c := range []struct {
		args map[string]any
		left bool
	}{
		{map[string]any{"charge_id": "ch_1", "Idempotency-Key": "k1"}, true},
		{map[string]any{"charge_id": "ch_2", "amount": 500, "Idempotency-Key": "k2"}, false},
	} {
		_, v := o.http(t, matthewKey, "GET", "/"+o.ask(t, c.args), "")
		left, _ := v["request"].(map[string]any)["not_given"].(map[string]any)
		about, ok := left["amount"].(string)
		if ok != c.left || c.left && !strings.Contains(about, "refund everything") {
			t.Errorf("%v: not_given = %v", c.args, left)
		}
		if _, ok := left["charge_id"]; ok {
			t.Errorf("%v: an argument that was given is listed: %v", c.args, left)
		}
	}
}

const transferSpec = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/transfers":{"post":{"operationId":"create_transfer",
	"parameters":[{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string"}},{"name":"X-Account","in":"header","schema":{"type":"string"}}],
	"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["iban","amount"],
		"properties":{"iban":{"type":"string","x-writgate-sensitive":true},"amount":{"type":"integer"},"note":{"type":"string"}}}}}},
	"responses":{"200":{"description":"ok"}}}}}}`

func transferOffice(t *testing.T) *office {
	t.Helper()
	path := filepath.Join(t.TempDir(), "spec.json")
	if err := os.WriteFile(path, []byte(transferSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	return startOffice(t, auditOpts{spec: path}, 0)
}

func transfer(key string, more map[string]any) map[string]any {
	args := map[string]any{"iban": "GB33BUKB20201555555555", "amount": 5, "Idempotency-Key": key}
	maps.Copy(args, more)
	return args
}

func (o *office) askTransfer(t *testing.T, args map[string]any) string {
	t.Helper()
	res := o.call(t, "create_transfer", args)
	s, _ := res.StructuredContent.(map[string]any)
	id, _ := s["approval_id"].(string)
	if id == "" {
		t.Fatalf("not held: %s", text(res))
	}
	return id
}

// The person has just seen the marked value, and can quote it.
func TestAReasonDoesNotPutAMarkedValueInTheLog(t *testing.T) {
	const withheld = "[not logged: it holds a marked value]"
	for reason, want := range map[string]string{
		"wrong account, GB33BUKB20201555555555 is not theirs": "wrong account, [redacted] is not theirs",
		"GB33 BUKB 2020 1555 5555 55 is not theirs":           withheld,
		"gb33-bukb-2020-1555-5555-55?":                        withheld,
		"wrong account, it ends in 55":                        "wrong account, it ends in 55",
	} {
		o := transferOffice(t)
		id := o.askTransfer(t, transfer("k1", nil))
		o.http(t, annaKey, "POST", "/"+id+"/reject", fmt.Sprintf(`{"reason":%q}`, reason))
		recs := o.records(t)
		if last := recs[len(recs)-1]; last.Error != want || (len(last.Redacted) == 1) != (want != reason) || strings.Contains(o.raw(t), "GB33") {
			t.Errorf("%s:\n%s", reason, o.raw(t))
		}
		if got := text(o.status(t, id)); !strings.Contains(got, reason) {
			t.Errorf("the agent is told: %s", got)
		}
		o.verify(t)
	}
}

// An optional header can name the account to pay from.
func TestAnotherHeaderIsAnotherCall(t *testing.T) {
	o := transferOffice(t)
	id := o.askTransfer(t, transfer("k1", map[string]any{"X-Account": "acct_1"}))
	refused := func(when, key string) {
		t.Helper()
		res := o.call(t, "create_transfer", transfer(key, map[string]any{"X-Account": "acct_2"}))
		if !res.IsError || !strings.Contains(text(res), "with other arguments") {
			t.Errorf("%s, another account with key %s = %s", when, key, text(res))
		}
	}
	refused("while it waits", "k1")
	refused("while it waits", "k2")
	if again := o.askTransfer(t, transfer("k2", map[string]any{"X-Account": "acct_1"})); again != id {
		t.Error("the same call was held twice")
	}
	o.http(t, annaKey, "POST", "/"+id+"/approve", "")
	refused("afterwards", "k1")
	if n := strings.Count(o.raw(t), "acct_2"); n != 3 || o.hits() != 1 {
		t.Errorf("%d records of the other account, %d requests", n, o.hits())
	}
	o.verify(t)
}

// A paid call must not be answered with "it has not happened yet" because
// another one for the same action waits.
func TestACallIsAnsweredWithItsOwnResult(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	paid := o.ask(t, refund("k1", 500))
	o.http(t, annaKey, "POST", "/"+paid+"/approve", "")
	waiting := o.ask(t, refund("k2", 500))
	if res := o.call(t, "create_refund", refund("k1", 500)); !strings.Contains(text(res), `"id":"re_1"`) {
		t.Errorf("the paid call again = %s", text(res))
	}
	res := o.call(t, "create_refund", refund("k3", 500))
	if note, _ := res.Content[len(res.Content)-1].(*mcp.TextContent); !strings.Contains(text(res), waiting) || note == nil || !strings.Contains(note.Text, "another Idempotency-Key (k2)") {
		t.Errorf("a third key = %s", text(res))
	}
	if res := o.call(t, "create_refund", refund("k2", 500)); !strings.Contains(text(res), waiting) || len(res.Content) != 1 {
		t.Errorf("the waiting call again = %s", text(res))
	}
	o.verify(t)
}

func TestThePersonSeesThatItWasApprovedBefore(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	first := o.ask(t, refund("k1", 500))
	_, v := o.http(t, annaKey, "POST", "/"+first+"/approve", "")
	if v["approved_before"] != nil {
		t.Errorf("the first one = %v", v)
	}
	other := refund("k0", 500)
	other["charge_id"] = "ch_2"
	if _, v := o.http(t, annaKey, "GET", "/"+o.ask(t, other), ""); v["approved_before"] != nil {
		t.Errorf("another charge = %v", v)
	}
	check := func(when string, o *office) {
		t.Helper()
		_, v := o.http(t, annaKey, "GET", "/"+o.ask(t, refund("k2", 500)), "")
		if got := fmt.Sprint(v["approved_before"]); !strings.Contains(got, first) || !strings.Contains(got, "by:anna") {
			t.Errorf("%s: approved_before = %s", when, got)
		}
	}
	check("at once", o)

	if err := o.log.Close(); err != nil {
		t.Fatal(err)
	}
	past, err := recovery.Approvals(audit.File(o.path))
	if err != nil {
		t.Fatal(err)
	}
	check("after a restart", startOffice(t, auditOpts{path: o.path, past: past}, 0))
}

// What a terminal doesn't show, or shows somewhere else, is written out.
func TestHiddenCharactersAreVisible(t *testing.T) {
	o := transferOffice(t)
	note := "\u202e000,1 yap\u200b\u009b31m\u2028\u2800\u3164 \U000e0041 Zoë 你好 🙂"
	id := o.askTransfer(t, transfer("k1", map[string]any{"note": note}))
	req, _ := http.NewRequest("GET", o.url+"/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+annaKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(raw), `\u202e000,1 yap\u200b\u009b31m\u2028\u2800\u3164 \udb40\udc41 Zoë 你好 🙂"`) {
		t.Errorf("the person gets %s", raw)
	}
	var v struct {
		Request struct{ Body struct{ Note string } }
	}
	if err := json.Unmarshal(raw, &v); err != nil || v.Request.Body.Note != note {
		t.Errorf("read back: %q, %v", v.Request.Body.Note, err)
	}
}

func TestWaitingCallsCannotFillTheMemory(t *testing.T) {
	o := transferOffice(t)
	big := strings.Repeat("x", maxHeldBytes/3)
	var ids []string
	for i := range 3 {
		res := o.call(t, "create_transfer", transfer(fmt.Sprintf("k%d", i), map[string]any{"amount": i, "note": big}))
		if s, ok := res.StructuredContent.(map[string]any); ok {
			ids = append(ids, s["approval_id"].(string))
		} else if i < 2 || !strings.Contains(text(res), "too many calls") {
			t.Fatalf("call %d = %s", i, text(res))
		}
	}
	if len(ids) != 2 {
		t.Fatalf("%d are held", len(ids))
	}
	// A decided one makes room, and is forgotten when that is needed.
	o.http(t, annaKey, "POST", "/"+ids[0]+"/reject", "")
	o.askTransfer(t, transfer("k3", map[string]any{"amount": 3, "note": big}))
	if got := text(o.status(t, ids[0])); !strings.Contains(got, "knows no approval") {
		t.Errorf("the oldest = %.200s", got)
	}
	if got := text(o.status(t, ids[1])); !strings.Contains(got, "Waiting for a person") {
		t.Errorf("one that waits = %.200s", got)
	}
}

func TestARejectedCallIsNeverSent(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	if code, _ := o.http(t, annaKey, "POST", "/"+id+"/reject", `{"raeson":"x"}`); code != 400 {
		t.Errorf("a misspelled reason = %d", code)
	}
	if code, v := o.http(t, annaKey, "POST", "/"+id+"/reject", `{"reason":"wrong customer, key `+apiKey+`"}`); code != 200 || v["status"] != "rejected" {
		t.Errorf("reject = %d %v", code, v)
	}
	if code, _ := o.http(t, matthewKey, "POST", "/"+id+"/approve", ""); code != 409 {
		t.Errorf("approve after reject = %d", code)
	}
	for _, res := range []*mcp.CallToolResult{o.status(t, id), o.call(t, "create_refund", refund("k1", 500))} {
		if strings.Contains(text(res), apiKey) {
			t.Error("the agent gets the API key")
		}
		if !res.IsError || !strings.Contains(text(res), `The reason: "wrong customer, key `) || !strings.Contains(text(res), `". Nothing was sent.`) || !strings.Contains(text(res), "Nothing was sent") {
			t.Errorf("result = %s", text(res))
		}
	}
	if o.hits() != 0 || types(o.records(t)) != "held decided:rejected denied" || o.records(t)[1].By != "anna" {
		t.Errorf("hits = %d\n%s", o.hits(), o.raw(t))
	}
	if strings.Contains(o.raw(t), apiKey) {
		t.Error("the API key is in the log")
	}
	o.verify(t)
	// With a new key it is a new request, for a person to judge.
	if again := o.ask(t, refund("k2", 500)); again == id {
		t.Error("the rejected number came back for a new request")
	}
}

func TestAnExpiredCallIsNeverSent(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	// The timer hasn't fired, as after a laptop slept.
	o.approvals.mu.Lock()
	o.approvals.now = func() time.Time { return time.Now().Add(DefaultApprovalExpiry + time.Second) }
	o.approvals.mu.Unlock()
	if code, v := o.http(t, matthewKey, "POST", "/"+id+"/approve", ""); code != 409 || v["approval"].(map[string]any)["status"] != "expired" {
		t.Errorf("approve = %d %v", code, v)
	}
	if o.hits() != 0 || types(o.records(t)) != "held decided:expired" {
		t.Errorf("hits = %d, records: %s", o.hits(), types(o.records(t)))
	}
	o.verify(t)
	if again := o.ask(t, refund("k1", 500)); again == id {
		t.Error("an expired call can't be asked for again")
	}
}

func TestTheTimerExpiresACall(t *testing.T) {
	o := startOffice(t, auditOpts{}, 30*time.Millisecond)
	id := o.ask(t, refund("k1", 500))
	deadline := time.Now().Add(5 * time.Second)
	for types(o.records(t)) != "held decided:expired" {
		if time.Now().After(deadline) {
			t.Fatalf("records: %s", types(o.records(t)))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if res := o.status(t, id); !res.IsError || !strings.Contains(text(res), "Nothing was sent") {
		t.Errorf("result = %s", text(res))
	}
}

func TestStoppingCancelsWhatWaits(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	o.approvals.Close()
	if code, _ := o.http(t, matthewKey, "POST", "/"+id+"/approve", ""); code != 409 {
		t.Errorf("approve after closing = %d", code)
	}
	if res := o.call(t, "create_refund", refund("k2", 700)); !res.IsError {
		t.Errorf("a call after closing was held: %s", text(res))
	}
	if o.hits() != 0 || types(o.records(t)) != "held decided:cancelled denied" {
		t.Errorf("hits = %d, records: %s", o.hits(), types(o.records(t)))
	}
	o.verify(t)
}

// reopen opens the log of a writgate that was killed.
func reopen(t *testing.T, before *office, p *policy.Policy) *audited {
	t.Helper()
	if err := before.log.Close(); err != nil {
		t.Fatal(err)
	}
	past, err := recovery.Approvals(audit.File(before.path))
	if err != nil {
		t.Fatal(err)
	}
	o := auditOpts{path: before.path, past: past}
	if len(p.Ask) > 0 {
		o.approvals = NewApprovals(0)
	}
	return startAudited(t, p, o)
}

func TestARestartCancelsWhatWaited(t *testing.T) {
	for name, p := range map[string]*policy.Policy{"same policy": asking, "nothing to ask any more": demo} {
		t.Run(name, func(t *testing.T) {
			before := startOffice(t, auditOpts{}, 0)
			sent := before.ask(t, refund("k1", 500))
			before.http(t, matthewKey, "POST", "/"+sent+"/approve", "")
			waiting := before.ask(t, refund("k2", 900))
			after := reopen(t, before, p)
			recs := after.records(t)
			if last := recs[len(recs)-1]; last.Result != audit.ResultCancelled || last.CallID != waiting {
				t.Errorf("records: %s", types(recs))
			}
			(&office{audited: after}).verify(t)
			if after.hits() != 0 {
				t.Errorf("a restart sent %v", after.seen)
			}
			if p != asking {
				return
			}
			if res := after.call(t, ApprovalTool, map[string]any{"approval_id": sent}); res.IsError || !strings.Contains(text(res), "accepted it (HTTP 200)") {
				t.Errorf("sent before = %s", text(res))
			}
			if res := after.call(t, ApprovalTool, map[string]any{"approval_id": waiting}); !res.IsError || !strings.Contains(text(res), "Nothing was sent") {
				t.Errorf("waiting before = %s", text(res))
			}
		})
	}
}

func TestAWaitingCallKeepsItsKeyAndTarget(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	other := refund("k1", 500)
	other["charge_id"] = "ch_2"
	if res := o.call(t, "create_refund", other); !res.IsError || !strings.Contains(text(res), id) || !strings.Contains(text(res), "new Idempotency-Key") {
		t.Errorf("the key for another charge = %s", text(res))
	}
	// The agent must not take the first approval for one of its new amount.
	for _, key := range []string{"k1", "k2"} {
		if res := o.call(t, "create_refund", refund(key, 900)); !res.IsError || !strings.Contains(text(res), id) || !strings.Contains(text(res), "with other arguments") {
			t.Errorf("another amount with key %s = %s", key, text(res))
		}
	}
	if o.hits() != 0 {
		t.Errorf("the API got %v", o.seen)
	}
	o.verify(t)
}

func TestArgumentsThatDontFitAreNotHeld(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	res := o.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "amount": "lots"})
	if !res.IsError || !strings.Contains(text(res), "Invalid arguments") || types(o.records(t)) != "denied" {
		t.Errorf("result = %s, records: %s", text(res), types(o.records(t)))
	}
	o.verify(t)
}

func TestNothingIsSentWhenADecisionCantBeWritten(t *testing.T) {
	for failFrom := 1; failFrom <= 3; failFrom++ {
		o := startOffice(t, auditOpts{sink: func(s audit.Sink) audit.Sink { return &flakySink{Sink: s, failFrom: failFrom} }}, 0)
		res := o.call(t, "create_refund", refund("k1", 500))
		if failFrom == 1 {
			if !res.IsError || o.hits() != 0 {
				t.Errorf("result = %s", text(res))
			}
			continue
		}
		id := res.StructuredContent.(map[string]any)["approval_id"].(string)
		code, v := o.http(t, matthewKey, "POST", "/"+id+"/approve", "")
		if a, _ := v["approval"].(map[string]any); a["status"] != "refused" {
			t.Errorf("failing from write %d, the person is told: %v", failFrom, v)
		}
		if o.hits() != 0 || code != 503 {
			t.Errorf("failing from write %d: approve = %d, the API got %v", failFrom, code, o.seen)
		}
		if res := o.status(t, id); !res.IsError || !strings.Contains(text(res), "not sent") {
			t.Errorf("result = %s", text(res))
		}
	}
}

func TestAnUnknownResultAfterApproval(t *testing.T) {
	o := startOffice(t, auditOpts{settle: -1}, 0)
	o.setAPI(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			_, _ = io.WriteString(w, `{"data":[{"id":"re_9","idempotency_key":"k1","amount":500}]}`)
			return
		}
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	})
	id := o.ask(t, refund("k1", 500))
	o.http(t, matthewKey, "POST", "/"+id+"/approve", "")
	if res := o.status(t, id); !res.IsError || !strings.Contains(text(res), "result is unknown") {
		t.Errorf("result = %s", text(res))
	}
	// A new key is looked up and refused before a person is bothered.
	res := o.call(t, "create_refund", refund("k2", 500))
	if !res.IsError || !strings.Contains(text(res), "re_9") {
		t.Errorf("a new attempt = %s", text(res))
	}
	if n := strings.Count(types(o.records(t)), "held"); n != 1 {
		t.Errorf("%d calls were held", n)
	}
	o.verify(t)
}

func TestTheNumberOfWaitingCallsIsLimited(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	for i := range MaxWaiting {
		args := refund(fmt.Sprintf("k%d", i), 500)
		args["charge_id"] = fmt.Sprintf("ch_%d", i)
		o.ask(t, args)
	}
	args := refund("one-more", 500)
	args["charge_id"] = "ch_more"
	if res := o.call(t, "create_refund", args); !res.IsError || !strings.Contains(text(res), "too many calls") {
		t.Errorf("result = %s", text(res))
	}
}

func TestWhatThePolicyAsksAboutIsSaid(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	list, err := o.session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, tool := range list.Tools {
		says := strings.Contains(tool.Description, askNote)
		if says != strings.HasPrefix(tool.Name, "create_") {
			t.Errorf("%s: %s", tool.Name, tool.Description)
		}
		if says || tool.Name == ApprovalTool {
			seen++
		}
	}
	if seen != 3 {
		t.Errorf("%d tools, want create_charge, create_refund and %s", seen, ApprovalTool)
	}
	// Asking is not a call to the API, and an unknown number says nothing.
	if res := o.status(t, "0190-nope"); !res.IsError || len(o.records(t)) != 0 {
		t.Errorf("an unknown number = %s", text(res))
	}
	// Without anything to ask, there is no such tool.
	for _, name := range listed(t, startAudited(t, demo, auditOpts{}).session) {
		if name == ApprovalTool {
			t.Error("get_approval is served without an ask list")
		}
	}
}

func TestAnAskListNeedsApprovals(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	if _, err := New(Config{Tools: a.tools, Client: a.client, Policy: asking, Audit: a.log, Logger: slog.New(slog.DiscardHandler)}); err == nil {
		t.Error("a policy that asks was served with nobody to ask")
	}
}

func TestParseKeys(t *testing.T) {
	good, err := ParseKeys("matthew="+matthewKey+", anna="+annaKey, httpKey, "")
	if err != nil || len(good) != 2 || good[1] != (NamedKey{"anna", annaKey}) {
		t.Errorf("got %v %v", good, err)
	}
	for name, s := range map[string]string{
		"nothing":               "",
		"no name":               matthewKey,
		"short":                 "matthew=short",
		"the agent's key":       "matthew=" + httpKey,
		"one key for two":       "matthew=" + matthewKey + ",anna=" + matthewKey,
		"one name twice":        "matthew=" + matthewKey + ",Matthew=" + annaKey,
		"trailing comma":        "matthew=" + matthewKey + ",",
		"space in a key":        "matthew=matthew key 0123456789",
		"swapped":               "3f9c0123456789=matthew",
		"key ends in =":         "bWF0dGhldy1rZXkt0123456789=",
		"swapped, twice":        matthewKey + "=daily-reconciliation-1," + matthewKey + "=daily-reconciliation-2",
		"swapped, one for both": "3f9c0123456789=daily-reconciliation,4a1d0123456789=daily-reconciliation",
	} {
		if got, err := ParseKeys(s, httpKey, ""); err == nil {
			t.Errorf("%s: got %v", name, got)
		} else if strings.Contains(err.Error(), "0123456789") {
			t.Errorf("%s: the error shows a key: %v", name, err)
		}
	}
}

// What a person approved is what was sent, or the log says otherwise.
func TestVerifyTiesEachRequestToItsApproval(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	o.http(t, matthewKey, "POST", "/"+id+"/approve", "")
	o.verify(t)
	data, err := os.ReadFile(o.path)
	if err != nil {
		t.Fatal(err)
	}
	var recs []audit.Record
	for line := range strings.Lines(string(data)) {
		var r audit.Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	for name, c := range map[string]struct {
		edit func([]audit.Record) []audit.Record
		want string
	}{
		"untouched":            {func(r []audit.Record) []audit.Record { return r }, ""},
		"approval removed":     {func(r []audit.Record) []audit.Record { return append(r[:1:1], r[2:]...) }, "has no approval"},
		"held removed":         {func(r []audit.Record) []audit.Record { return r[1:] }, "isn't a held call"},
		"rejected instead":     {func(r []audit.Record) []audit.Record { r[1].Result = "rejected"; return r }, "has no approval"},
		"no name":              {func(r []audit.Record) []audit.Record { r[1].By = ""; return r }, "not by whom"},
		"link removed":         {func(r []audit.Record) []audit.Record { r[2].HeldSeq = 0; return r }, "without the approval"},
		"other amount":         {func(r []audit.Record) []audit.Record { r[2].Arguments = json.RawMessage(`{"amount":9}`); return r }, "is not the request that was approved"},
		"other target":         {func(r []audit.Record) []audit.Record { q := *r[2].Request; q.URL += "x"; r[2].Request = &q; return r }, "is not the request that was approved"},
		"another program":      {func(r []audit.Record) []audit.Record { r[2].Program = "x"; return r }, "is not the request that was approved"},
		"sent twice":           {func(r []audit.Record) []audit.Record { return append(r, r[2], r[3]) }, "was sent again"},
		"approved twice":       {func(r []audit.Record) []audit.Record { return append(r[:2:2], r[1:]...) }, "already decided"},
		"cancelled after sent": {func(r []audit.Record) []audit.Record { d := r[1]; d.Result = "cancelled"; return append(r, d) }, "already decided"},
	} {
		t.Run(name, func(t *testing.T) {
			// Written again from the start, so the chain itself is whole.
			path := t.TempDir() + "/a.jsonl"
			sink, err := audit.OpenFile(path)
			if err != nil {
				t.Fatal(err)
			}
			log, err := audit.New(sink, audit.Options{})
			if err != nil {
				t.Fatal(err)
			}
			moved := map[uint64]uint64{}
			for _, r := range c.edit(append([]audit.Record(nil), recs...)) {
				was := r.Seq
				if n, ok := moved[r.HeldSeq]; ok {
					r.HeldSeq = n
				}
				if n, ok := moved[r.IntentSeq]; ok {
					r.IntentSeq = n
				}
				if moved[was], err = log.Append(&r, false); err != nil {
					t.Fatal(err)
				}
			}
			_ = log.Close()
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			rep, err := audit.Verify(f, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := fmt.Sprint(rep.Problems)
			if c.want == "" && !rep.OK() || c.want != "" && !strings.Contains(got, c.want) {
				t.Errorf("problems = %s, want %q", got, c.want)
			}
		})
	}
}

// lost makes a refund with key k1 whose result nobody knows.
func (o *office) lost(t *testing.T) {
	t.Helper()
	o.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	})
	id := o.ask(t, refund("k1", 500))
	o.http(t, matthewKey, "POST", "/"+id+"/approve", "")
}

func TestARetryThatIsLookedUpIsStillHeldOnce(t *testing.T) {
	o := startOffice(t, auditOpts{settle: -1}, 0)
	o.lost(t)
	// Both retries are past the first check while the lookup runs.
	var both sync.WaitGroup
	both.Add(2)
	o.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		both.Done()
		both.Wait()
		w.WriteHeader(http.StatusInternalServerError)
	})
	var wg sync.WaitGroup
	ids := make([]string, 2)
	for i := range ids {
		wg.Go(func() { ids[i] = o.ask(t, refund("k1", 500)) })
	}
	wg.Wait()
	if ids[0] != ids[1] {
		t.Errorf("two people would be asked: %v", ids)
	}
	o.verify(t)
}

func TestAnEarlierCallIsCheckedAgainWhenApproved(t *testing.T) {
	o := startOffice(t, auditOpts{settle: -1}, 0)
	o.lost(t)
	o.setAPI(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	id := o.ask(t, refund("k1", 500)) // the lookup can't say yet
	posts := 0
	o.setAPI(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts++
		}
		_, _ = io.WriteString(w, `{"data":[{"id":"re_9","idempotency_key":"k1","amount":500}]}`)
	})
	if code, v := o.http(t, matthewKey, "POST", "/"+id+"/approve", ""); code != 200 || v["status"] != "refused" {
		t.Errorf("approve = %d %v", code, v)
	}
	if res := o.status(t, id); posts != 0 || !res.IsError || !strings.Contains(text(res), "re_9") {
		t.Errorf("%d requests were sent, the agent is told %s", posts, text(res))
	}
	if rep := o.verify(t); rep.Approvals[1].Open() || rep.Approvals[1].Sent {
		t.Errorf("approval = %+v", rep.Approvals[1])
	}
}

func TestAnApprovedCallGoesOnWhenThePersonLeaves(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	id := o.ask(t, refund("k1", 500))
	ctx, leave := context.WithCancel(context.Background())
	o.setAPI(func(w http.ResponseWriter, _ *http.Request) {
		leave()
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(w, `{"id":"re_1"}`)
	})
	if err := o.approvals.Approve(ctx, id, "matthew"); err != nil {
		t.Fatal(err)
	}
	if res := o.status(t, id); res.IsError {
		t.Errorf("result = %s", text(res))
	}
}
