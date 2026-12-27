//go:build e2e

// Package e2e runs the writgate binary against the real payments API, the
// way an agent and an operator would use it. It needs the Compose stack:
//
//	cd examples/payments-api && docker compose up -d --build --wait
//	go test -tags e2e -count=1 ./e2e
//
// WRITGATE_E2E_API and PAYMENTS_API_KEY point it at another address or key.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	spec      = "../examples/payments-api/openapi.json"
	policy    = "../examples/payments-api/writgate.yaml" // allow: [readonly, create_refund]
	httpKey   = "e2e-http-key-0123456789"
	personKey = "e2e-person-key-0123456789"
)

var (
	apiURL = envOr("WRITGATE_E2E_API", "http://localhost:8000")
	apiKey = envOr("PAYMENTS_API_KEY", "sk_test_local")
	bin    string // the writgate binary under test
	run    = strconv.FormatInt(time.Now().UnixNano(), 36)
)

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "writgate-e2e")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer func() { _ = os.RemoveAll(dir) }()
		bin = filepath.Join(dir, "writgate")
		build := exec.Command("go", "build", "-o", bin, ".")
		build.Dir = ".."
		if out, err := build.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build writgate: %v\n%s", err, out)
			return 1
		}
		resp, err := http.Get(apiURL + "/openapi.json")
		if err != nil {
			fmt.Fprintf(os.Stderr, "the payments API is not at %s: %v\nstart it: cd examples/payments-api && docker compose up -d --build --wait\n", apiURL, err)
			return 1
		}
		_ = resp.Body.Close()
		return m.Run()
	}())
}

// api calls the payments API directly, as the business's own systems would.
func api(t *testing.T, method, path, idempotencyKey string, body any) map[string]any {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, apiURL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("%s %s: %s: %s", method, path, resp.Status, data)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("%s %s: %v: %s", method, path, err, data)
	}
	return out
}

// charge creates a charge and returns its id.
func charge(t *testing.T, customer string, amount int, key string) string {
	t.Helper()
	return api(t, "POST", "/charges", key, map[string]any{"amount": amount, "customer_id": customer})["id"].(string)
}

func refunded(t *testing.T, chargeID string) float64 {
	t.Helper()
	return api(t, "GET", "/charges/"+chargeID, "", nil)["amount_refunded"].(float64)
}

// agent is an MCP client with writgate started over stdio, as Claude Code
// starts it.
type agent struct {
	*mcp.ClientSession
	cmd *exec.Cmd
}

func serve(upstream, log string, more ...string) *exec.Cmd {
	args := append([]string{"serve", "--spec", spec, "--upstream", upstream, "--policy", policy, "--audit-log", log}, more...)
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "WRITGATE_UPSTREAM_API_KEY="+apiKey, "WRITGATE_HTTP_KEY="+httpKey, "WRITGATE_APPROVER_KEYS=matthew="+personKey)
	return cmd
}

func startAgent(t *testing.T, upstream, log string) *agent {
	t.Helper()
	cmd := serve(upstream, log)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0"}, nil).
		Connect(context.Background(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("start writgate: %v\n%s", err, stderr.String())
	}
	t.Cleanup(func() {
		_ = cs.Close()
		if t.Failed() {
			t.Logf("writgate stderr:\n%s", stderr.String())
		}
	})
	return &agent{cs, cmd}
}

// call calls a tool and returns its text and whether it was an error result.
func call(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	var text string
	if len(res.Content) > 0 {
		text = res.Content[0].(*mcp.TextContent).Text
	}
	return text, res.IsError
}

// ok calls a tool that must succeed and returns its JSON result.
func ok(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) map[string]any {
	t.Helper()
	text, isErr := call(t, cs, tool, args)
	if isErr {
		t.Fatalf("%s: %s", tool, text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s: %v: %s", tool, err, text)
	}
	return out
}

// writgate runs an operator command and returns its output and exit code.
func writgate(t *testing.T, args ...string) (string, int) {
	t.Helper()
	out, err := exec.Command(bin, args...).CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	code := 0
	if exit != nil {
		code = exit.ExitCode()
	}
	return string(out), code
}

// types lists the record types in an audit log, in order.
func types(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for line := range strings.Lines(string(data)) {
		var r struct {
			Type   string `json:"type"`
			Result string `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad audit line %q: %v", line, err)
		}
		if r.Result != "" {
			r.Type += ":" + r.Result
		}
		out = append(out, r.Type)
	}
	return out
}

// The demo story (docs/SPEC.md section 8), steps 1 to 3: a support agent
// fixes a duplicate charge, can't do anything else, and the log proves it.
func TestSupportAgentRefundsADuplicateCharge(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	customer := "cus_e2e_" + run
	charge(t, customer, 1200, "e2e-charge-a-"+run)
	charge(t, customer, 1200, "e2e-charge-b-"+run) // charged twice by mistake

	a := startAgent(t, apiURL, log)
	tools, err := a.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	sort.Strings(names)
	if got := strings.Join(names, " "); got != "create_refund get_charge list_charges list_refunds" {
		t.Fatalf("tools = %s", got)
	}

	// The agent finds the duplicate and refunds the newer charge.
	found := ok(t, a.ClientSession, "list_charges", map[string]any{"customer_id": customer})["data"].([]any)
	if len(found) != 2 {
		t.Fatalf("list_charges found %d charges, want 2", len(found))
	}
	duplicate := found[0].(map[string]any)["id"].(string) // newest first
	refund := ok(t, a.ClientSession, "create_refund", map[string]any{"charge_id": duplicate, "reason": "duplicate", "Idempotency-Key": "e2e-refund-" + run})
	if refund["amount"].(float64) != 1200 {
		t.Errorf("refund = %v", refund)
	}
	if got := ok(t, a.ClientSession, "get_charge", map[string]any{"charge_id": duplicate})["amount_refunded"].(float64); got != 1200 {
		t.Errorf("amount_refunded = %v, want 1200", got)
	}

	// It can't charge anyone or take the refund back, even by forcing the call.
	for _, tool := range []string{"create_charge", "cancel_refund"} {
		text, isErr := call(t, a.ClientSession, tool, map[string]any{})
		if want := "Denied by writgate policy: " + tool + " is not allowed"; !isErr || text != want {
			t.Errorf("%s = %q (error %v), want %q", tool, text, isErr, want)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatalf("stop writgate: %v", err)
	}

	want := "intent outcome:completed intent outcome:completed intent outcome:completed denied denied"
	if got := strings.Join(types(t, log), " "); got != want {
		t.Errorf("audit log = %s\nwant        %s", got, want)
	}
	data, _ := os.ReadFile(log)
	if bytes.Contains(data, []byte(apiKey)) {
		t.Error("the API key is in the audit log")
	}
	if out, code := writgate(t, "audit", "verify", log); code != 0 || !strings.Contains(out, "OK") {
		t.Fatalf("audit verify = exit %d:\n%s", code, out)
	}

	// Someone edits the log by hand: the refund's reason, in record 3.
	edited := bytes.Replace(data, []byte(`"reason":"duplicate"`), []byte(`"reason":"fraudulent"`), 1)
	if bytes.Equal(edited, data) {
		t.Fatal("nothing to edit in the log")
	}
	if err := os.WriteFile(log, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	out, code := writgate(t, "audit", "verify", log)
	if code != 1 || !strings.Contains(out, "BROKEN") || !strings.Contains(out, "record 3") {
		t.Errorf("audit verify on an edited log = exit %d, want 1 naming record 3:\n%s", code, out)
	}
}

// Step 4 of the demo story: writgate is killed after the API has made the
// refund but before the reply arrives, and the next start works out what
// happened without refunding twice.
func TestRefundInterruptedByACrashIsRecovered(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	id := charge(t, "cus_e2e_crash_"+run, 1000, "e2e-crash-charge-"+run)

	// A proxy that lets the refund reach the API, then holds the reply.
	target, err := url.Parse(apiURL)
	if err != nil {
		t.Fatal(err)
	}
	made, release := make(chan struct{}, 1), make(chan struct{})
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.Request.Method == "POST" && strings.HasSuffix(resp.Request.URL.Path, "/refunds") {
			made <- struct{}{}
			<-release
		}
		return nil
	}
	slow := httptest.NewServer(proxy)
	defer slow.Close()
	defer close(release)

	a := startAgent(t, slow.URL, log)
	go func() {
		_, _ = a.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_refund",
			Arguments: map[string]any{"charge_id": id, "amount": 400, "Idempotency-Key": "e2e-crash-refund-" + run}})
	}()
	select {
	case <-made:
	case <-time.After(30 * time.Second):
		t.Fatal("the refund never reached the API")
	}
	if err := a.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()

	if got := strings.Join(types(t, log), " "); got != "intent" {
		t.Fatalf("audit log after the crash = %s, want only the intent", got)
	}
	if out, _ := writgate(t, "audit", "verify", log); !strings.Contains(out, "unknown") {
		t.Errorf("audit verify does not list the unknown call:\n%s", out)
	}

	// Restart: recovery asks the API by Idempotency-Key before serving.
	b := startAgent(t, apiURL, log)
	if _, err := b.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("stop writgate: %v", err)
	}
	if got := strings.Join(types(t, log), " "); got != "intent recovered:applied" {
		t.Errorf("audit log after the restart = %s, want intent recovered:applied", got)
	}
	if out, code := writgate(t, "audit", "verify", log); code != 0 || !strings.Contains(out, "OK") {
		t.Errorf("audit verify = exit %d:\n%s", code, out)
	}
	if got := refunded(t, id); got != 400 {
		t.Errorf("amount_refunded = %v, want 400: refunded once", got)
	}
}

// The same server over HTTP: a key is required, and a call is audited.
func TestOverHTTP(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	id := charge(t, "cus_e2e_http_"+run, 700, "e2e-http-charge-"+run)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cmd := serve(apiURL, log, "--transport", "http", "--listen", addr)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		if t.Failed() {
			t.Logf("writgate stderr:\n%s", stderr.String())
		}
	}()
	base := "http://" + addr
	up := false
	for i := 0; i < 100 && !up; i++ {
		time.Sleep(50 * time.Millisecond)
		if resp, err := http.Get(base + "/healthz"); err == nil {
			_ = resp.Body.Close()
			up = resp.StatusCode == http.StatusOK
		}
	}
	if !up {
		t.Fatal("writgate did not come up")
	}

	resp, err := http.Post(base+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a key: %s, want 401", resp.Status)
	}

	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0"}, nil).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: base + "/mcp", HTTPClient: &http.Client{Transport: bearer(httpKey)}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := ok(t, cs, "get_charge", map[string]any{"charge_id": id})["amount"].(float64); got != 700 {
		t.Errorf("amount = %v, want 700", got)
	}
	_ = cs.Close()

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("writgate after SIGTERM: %v", err)
	}
	if got := strings.Join(types(t, log), " "); got != "intent outcome:completed" {
		t.Errorf("audit log = %s", got)
	}
	if out, code := writgate(t, "audit", "verify", log); code != 0 {
		t.Errorf("audit verify = exit %d:\n%s", code, out)
	}
}

// With an ask list a refund waits for a person: nothing moves before the
// approval, once after it, and what still waits is cancelled when writgate
// stops.
func TestARefundWaitsForAPerson(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	id := charge(t, "cus_e2e_ask_"+run, 900, "e2e-ask-charge-"+run)
	addrs := []string{freeAddr(t), freeAddr(t)}
	agentURL, peopleURL := "http://"+addrs[0]+"/mcp", "http://"+addrs[1]+"/approvals"
	cmd := serve(apiURL, log, "--policy", "ask.yaml", "--transport", "http", "--listen", addrs[0], "--approvals-listen", addrs[1])
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		if t.Failed() {
			t.Logf("writgate stderr:\n%s", stderr.String())
		}
	}()
	waitFor(t, "http://"+addrs[0]+"/healthz")
	waitFor(t, "http://"+addrs[1]+"/healthz")

	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0"}, nil).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: agentURL, HTTPClient: &http.Client{Transport: bearer(httpKey)}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(amount int, key string) string {
		t.Helper()
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_refund", Arguments: map[string]any{"charge_id": id, "amount": amount, "Idempotency-Key": key}})
		if err != nil || res.IsError {
			t.Fatalf("create_refund: %v %+v", err, res)
		}
		number, _ := res.StructuredContent.(map[string]any)["approval_id"].(string)
		return number
	}
	approve := func(key, number string) int {
		t.Helper()
		resp, err := (&http.Client{Transport: bearer(key)}).Post(peopleURL+"/"+number+"/approve", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	number := ask(400, "e2e-ask-refund-"+run)
	if code := approve(httpKey, number); code != http.StatusUnauthorized {
		t.Errorf("the agent's key approving = %d, want 401", code)
	}
	if got := refunded(t, id); got != 0 {
		t.Fatalf("refunded %v before the approval", got)
	}
	if code := approve(personKey, number); code != http.StatusOK {
		t.Fatalf("approve = %d", code)
	}
	if code := approve(personKey, number); code != http.StatusConflict {
		t.Errorf("approve again = %d, want 409", code)
	}
	if got := ok(t, cs, "get_approval", map[string]any{"approval_id": number})["amount"].(float64); got != 400 {
		t.Errorf("the agent is told %v, want the refund of 400", got)
	}
	ask(100, "e2e-ask-later-"+run)
	_ = cs.Close()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("writgate after SIGTERM: %v", err)
	}
	if got := refunded(t, id); got != 400 {
		t.Errorf("refunded %v in all, want 400", got)
	}
	if got := strings.Join(types(t, log), " "); got != "held decided:approved intent outcome:completed held decided:cancelled" {
		t.Errorf("audit log = %s", got)
	}
	out, code := writgate(t, "audit", "verify", log)
	if code != 0 || !strings.Contains(out, "2 calls were held for a person, 1 approved and sent") {
		t.Errorf("audit verify = exit %d:\n%s", code, out)
	}
	for _, secret := range []string{apiKey, httpKey, personKey} {
		if data, _ := os.ReadFile(log); bytes.Contains(data, []byte(secret)) {
			t.Error("a key is in the audit log")
		}
	}
}

// Two programs with a key each: the log tells them apart, and after a
// restart without one of the keys the other still works.
func TestEachProgramHasItsOwnKey(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	const checkKey, agentKey = "e2e-check-key-0123456789", "e2e-agent-key-0123456789"
	start := func(keys string) (string, func()) {
		addr := freeAddr(t)
		cmd := serve(apiURL, log, "--transport", "http", "--listen", addr)
		cmd.Env = append(cmd.Env, "WRITGATE_HTTP_KEY=", "WRITGATE_PROGRAM_KEYS="+keys)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		waitFor(t, "http://"+addr+"/healthz")
		return "http://" + addr + "/mcp", func() {
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Errorf("writgate after SIGTERM: %v", err)
			}
		}
	}
	list := func(url, key string) error {
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "same-name", Version: "1.0"}, nil).Connect(context.Background(),
			&mcp.StreamableClientTransport{Endpoint: url, HTTPClient: &http.Client{Transport: bearer(key)}, DisableStandaloneSSE: true}, nil)
		if err != nil {
			return err
		}
		defer func() { _ = cs.Close() }()
		ok(t, cs, "list_charges", nil)
		return nil
	}

	url, stop := start("daily-check=" + checkKey + ",agent=" + agentKey)
	for _, key := range []string{checkKey, agentKey} {
		if err := list(url, key); err != nil {
			t.Fatal(err)
		}
	}
	stop()
	url, stop = start("daily-check=" + checkKey)
	if err := list(url, checkKey); err != nil {
		t.Errorf("the key that stayed: %v", err)
	}
	if err := list(url, agentKey); err == nil {
		t.Error("the key that was taken away still works")
	}
	stop()

	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for line := range strings.Lines(string(data)) {
		var r struct{ Type, Program string }
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if r.Type == "intent" {
			got = append(got, r.Program)
		}
	}
	if strings.Join(got, " ") != "daily-check agent daily-check" {
		t.Errorf("programs in the log = %v", got)
	}
	if bytes.Contains(data, []byte(checkKey)) || bytes.Contains(data, []byte(agentKey)) {
		t.Error("a key is in the audit log")
	}
	if out, code := writgate(t, "audit", "verify", log); code != 0 {
		t.Errorf("audit verify = exit %d:\n%s", code, out)
	}
}

// freeAddr returns an address nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func waitFor(t *testing.T, url string) {
	t.Helper()
	for range 100 {
		if resp, err := http.Get(url); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s did not come up", url)
}

// bearer adds the HTTP key to every request.
type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}
