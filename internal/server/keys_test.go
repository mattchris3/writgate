package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
)

const (
	checkKey = "check-key-0123456789"
	agentKey = "agent-key-0123456789"
)

var programs = []NamedKey{{"daily-check", checkKey}, {"agent", agentKey}}

func serveKeys(t *testing.T, srv *mcp.Server, keys []NamedKey) string {
	t.Helper()
	h, err := HTTPHandler(srv, keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts.URL
}

// connect returns a session with key. Every program gives itself the same
// name, so only the key can tell them apart.
func connect(t *testing.T, url, key string) *mcp.ClientSession {
	t.Helper()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1.0"}, nil).Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: url + MCPPath, HTTPClient: &http.Client{Transport: withHeaders{"Authorization": "Bearer " + key}}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func callAs(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// The log says whose key a call came with, whatever the caller says it is.
func TestTheLogSaysWhichProgramCalled(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	url := serveKeys(t, a.srv, programs)
	check, agent := connect(t, url, checkKey), connect(t, url, agentKey)
	callAs(t, check, "create_refund", refund("k1", 500))
	callAs(t, agent, "create_charge", map[string]any{})
	if _, err := check.CallTool(context.Background(), &mcp.CallToolParams{Name: "no_such_tool"}); err == nil {
		t.Error("an unknown tool was called")
	}
	var got []string
	for _, r := range a.records(t) {
		got = append(got, r.Type+":"+r.Program)
	}
	if want := "intent:daily-check outcome: denied:agent denied:daily-check"; strings.Join(got, " ") != want {
		t.Errorf("log = %v, want %s", got, want)
	}
	for _, k := range programs {
		if strings.Contains(a.raw(t), k.Key) {
			t.Errorf("the key of %s is in the log", k.Name)
		}
	}
}

// The refusal of a flood is recorded once, so that record must name who.
func TestTheLogSaysWhichProgramFloods(t *testing.T) {
	a := startAudited(t, demo, auditOpts{perMinute: 1})
	agent := connect(t, serveKeys(t, a.srv, programs), agentKey)
	for i := range 3 {
		callAs(t, agent, "create_refund", refund(fmt.Sprint("k", i), 500))
	}
	recs := a.records(t)
	if last := recs[len(recs)-1]; last.Type != audit.TypeDenied || !strings.Contains(last.Rule, "over the limit") || last.Program != "agent" {
		t.Errorf("last record = %+v", last)
	}
}

// Taking a program's key away shuts out that program and nobody else.
func TestRemovingOneKeyLeavesTheOther(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	url := serveKeys(t, a.srv, programs[:1])
	status := func(key string) int {
		req, _ := http.NewRequest("POST", url+MCPPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if kept, removed := status(checkKey), status(agentKey); kept != 200 || removed != 401 {
		t.Errorf("kept key = %d, removed key = %d", kept, removed)
	}
}

func TestSomebodyMustHaveAKey(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	if _, err := HTTPHandler(a.srv, nil, nil); err == nil {
		t.Error("served without any key")
	}
}

// An approval belongs to the program that asked. Another one can't read its
// result, nor get it by asking for the same thing.
func TestAnApprovalBelongsToTheProgramThatAsked(t *testing.T) {
	o := startOffice(t, auditOpts{}, 0)
	url := serveKeys(t, o.srv, programs)
	check, agent := connect(t, url, checkKey), connect(t, url, agentKey)
	res := callAs(t, agent, "create_refund", refund("k1", 500))
	id, _ := res.StructuredContent.(map[string]any)["approval_id"].(string)
	if id == "" {
		t.Fatalf("not held: %s", text(res))
	}
	if _, v := o.http(t, matthewKey, "GET", "/"+id, ""); v["program"] != "agent" {
		t.Errorf("the person sees program %v", v["program"])
	}
	other := func(when string) {
		t.Helper()
		unknown := text(callAs(t, check, ApprovalTool, map[string]any{"approval_id": "no-such-number"}))
		if got := text(callAs(t, check, ApprovalTool, map[string]any{"approval_id": id})); got != unknown {
			t.Errorf("%s, another program is told: %s", when, got)
		}
		if got := text(callAs(t, check, "create_refund", refund("k1", 500))); !strings.Contains(got, "another program") || strings.Contains(got, id) {
			t.Errorf("%s, another program that asks for the same is told: %s", when, got)
		}
	}
	other("while it waits")
	clash := refund("k1", 500)
	clash["charge_id"] = "ch_2"
	if got := text(callAs(t, check, "create_refund", clash)); !strings.Contains(got, "new Idempotency-Key") || strings.Contains(got, id) {
		t.Errorf("another program with the same key for something else is told: %s", got)
	}
	if code, _ := o.http(t, matthewKey, "POST", "/"+id+"/approve", ""); code != 200 {
		t.Fatalf("approve = %d", code)
	}
	other("afterwards")
	if got := callAs(t, agent, ApprovalTool, map[string]any{"approval_id": id}); got.IsError {
		t.Errorf("the program that asked is told: %s", text(got))
	}
	if o.hits() != 1 {
		t.Errorf("the API was called %d times", o.hits())
	}
	for _, r := range o.records(t) {
		if (r.Type == audit.TypeHeld || r.Type == audit.TypeIntent) && r.Program != "agent" {
			t.Errorf("%s record has program %q", r.Type, r.Program)
		}
	}
	o.verify(t)
}

// Two programs on one machine both number their calls from 1.
func TestAProgramCannotCancelAnothersCall(t *testing.T) {
	a := startAudited(t, demo, auditOpts{})
	url := serveKeys(t, a.srv, programs)
	arrived, release := make(chan struct{}, 1), make(chan struct{})
	answer := sync.OnceFunc(func() { close(release) })
	t.Cleanup(answer)
	a.setAPI(slow(arrived, release))
	post := func(key, msg string) {
		req, _ := http.NewRequest("POST", url+MCPPath, strings.NewReader(msg))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		_ = resp.Body.Close()
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		post(agentKey, fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_refund","arguments":{"charge_id":"ch_1","Idempotency-Key":%q}}}`, "k1"))
	})
	<-arrived
	post(checkKey, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`)
	answer()
	wg.Wait()
	if got := a.lastResult(t); got != audit.ResultCompleted {
		t.Errorf("result = %s", got)
	}
}
