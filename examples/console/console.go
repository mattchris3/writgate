package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/openapi"
	"github.com/mattchris3/writgate/internal/policy"
	"github.com/mattchris3/writgate/internal/tools"
)

// console holds one demo: a customer with a duplicate charge, a policy, an
// audit log, and a writgate started on demand to serve the page's calls.
type console struct {
	bin, spec   string
	api, apiKey string

	mu       sync.Mutex
	tools    []*tools.Tool
	relay    *relay
	dir      string // this demo's files: policy and audit log
	customer string
	allow    []string
	deny     []string

	cs  *mcp.ClientSession // the running writgate, over stdio; nil when stopped
	cmd *exec.Cmd

	pending  *pendingCall // the refund a crash interrupted
	tampered *edit        // the hand edit to the log, if any

	restarted bool     // writgate has been started again since the crash
	asked     []string // what it sent the API while starting
}

type pendingCall struct {
	Tool string         `json:"tool"`
	Args map[string]any `json:"args"`
}

type edit struct {
	Seq      int    `json:"seq"`
	What     string `json:"what"` // the change, in words
	original string
}

func (c *console) init() error {
	doc, err := openapi.LoadFile(c.spec, openapi.Options{})
	if err != nil {
		return err
	}
	if c.tools, _, err = tools.Build(doc); err != nil {
		return err
	}
	if c.relay, err = newRelay(c.api, c.apiKey); err != nil {
		return err
	}
	return c.reset()
}

func (c *console) close() {
	c.stop()
	if c.dir != "" {
		_ = os.RemoveAll(c.dir)
	}
}

func (c *console) policyPath() string { return filepath.Join(c.dir, "writgate.yaml") }
func (c *console) logPath() string    { return filepath.Join(c.dir, "writgate.audit.jsonl") }
func (c *console) checkpointsPath() string {
	return filepath.Join(c.dir, "writgate.audit.checkpoints.jsonl")
}

// reset starts the demo again: a new customer charged twice, the demo
// policy and an empty audit log.
func (c *console) reset() error {
	c.stop()
	c.relay.reset()
	c.relay.forget()
	if c.dir != "" {
		_ = os.RemoveAll(c.dir)
	}
	dir, err := os.MkdirTemp("", "writgate-console")
	if err != nil {
		return err
	}
	c.dir, c.pending, c.tampered = dir, nil, nil
	c.restarted, c.asked = false, nil
	c.allow, c.deny = []string{policy.GroupReadOnly, "create_refund"}, nil
	if err := c.writePolicy(); err != nil {
		return err
	}

	c.customer = "cus_" + token(4)
	for _, ch := range []struct {
		amount     int
		desc, slug string
	}{{4000, "Order 1001", "1001"}, {1250, "Order 1002", "1002"}, {1250, "Order 1002", "1002-again"}} {
		body := map[string]any{"amount": ch.amount, "customer_id": c.customer, "description": ch.desc}
		if _, err := c.apiCall("POST", "/charges", c.customer+"-"+ch.slug, body); err != nil {
			return fmt.Errorf("seed the payments API at %s: %w", c.api, err)
		}
	}
	return nil
}

func token(n int) string {
	b := make([]byte, n)
	_, _ = crand.Read(b)
	return hex.EncodeToString(b)
}

func (c *console) policyText() string {
	text := "allow: [" + strings.Join(c.allow, ", ") + "]\n"
	if len(c.deny) > 0 {
		text += "deny:  [" + strings.Join(c.deny, ", ") + "]\n"
	}
	return text
}

func (c *console) writePolicy() error {
	return os.WriteFile(c.policyPath(), []byte(c.policyText()), 0o600)
}

func (c *console) decide(t *tools.Tool) policy.Decision {
	p, err := policy.Parse([]byte(c.policyText()))
	if err != nil {
		return policy.Decision{Rule: err.Error()}
	}
	return p.Decide(t)
}

// setAllowed edits the policy so that one tool is allowed or not, the way a
// person would: add or remove its name, and use deny to carve a tool out of
// the readonly group.
func (c *console) setAllowed(name string, allowed bool) error {
	i := slices.IndexFunc(c.tools, func(t *tools.Tool) bool { return t.Name() == name })
	if i < 0 {
		return fmt.Errorf("no tool named %q", name)
	}
	t := c.tools[i]
	drop := func(list []string) []string {
		return slices.DeleteFunc(list, func(s string) bool { return s == name })
	}
	c.allow, c.deny = drop(c.allow), drop(c.deny)
	switch now := c.decide(t).Allowed; {
	case allowed && !now:
		c.allow = append(c.allow, name)
	case !allowed && now:
		c.deny = append(c.deny, name)
	}
	c.stop() // writgate reads its policy at startup
	return c.writePolicy()
}

// session returns the running writgate, starting it if needed. Starting it
// runs recovery, as every start of writgate does.
func (c *console) session() (*mcp.ClientSession, error) {
	if c.cs != nil {
		return c.cs, nil
	}
	cmd := c.serve()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "console-agent", Version: "1.0"}, nil).
		Connect(ctx, &mcp.CommandTransport{Command: cmd, TerminateDuration: 3 * time.Second}, nil)
	if err != nil {
		return nil, fmt.Errorf("start writgate: %w: %s", err, lastLine(stderr.String()))
	}
	c.cs, c.cmd = cs, cmd
	return cs, nil
}

func (c *console) serve(more ...string) *exec.Cmd {
	args := append([]string{"serve", "--spec", c.spec, "--policy", c.policyPath(),
		"--upstream", c.relay.url, "--audit-log", c.logPath()}, more...)
	cmd := exec.Command(c.bin, args...)
	cmd.Env = append(os.Environ(), "WRITGATE_UPSTREAM_API_KEY="+c.apiKey)
	return cmd
}

// stop shuts writgate down cleanly, which writes a final checkpoint.
func (c *console) stop() {
	if c.cs != nil {
		_ = c.cs.Close()
		c.cs, c.cmd = nil, nil
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// callResult is what the agent got back from one tool call.
type callResult struct {
	Text         string `json:"text"`
	Refused      bool   `json:"refused"`
	Unauthorized int    `json:"unauthorized,omitempty"` // over HTTP: the status a request without the key got
}

func (c *console) call(tool string, args map[string]any, transport string) (*callResult, error) {
	if c.tampered != nil {
		return nil, errors.New("the log has a hand edit in it; undo the edit first")
	}
	if transport == "http" {
		return c.callHTTP(tool, args)
	}
	cs, err := c.session()
	if err != nil {
		return nil, err
	}
	return callTool(cs, tool, args)
}

func callTool(cs *mcp.ClientSession, tool string, args map[string]any) (*callResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if args == nil {
		args = map[string]any{}
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return nil, err
	}
	out := &callResult{Refused: res.IsError}
	if len(res.Content) > 0 {
		if t, ok := res.Content[0].(*mcp.TextContent); ok {
			out.Text = t.Text
		}
	}
	return out, nil
}

// callHTTP makes the same call through writgate's HTTP transport: a second
// writgate, started for this call on the same audit log.
func (c *console) callHTTP(tool string, args map[string]any) (*callResult, error) {
	c.stop() // one writer per log
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	key := token(16)
	cmd := c.serve("--transport", "http", "--listen", addr)
	cmd.Env = append(cmd.Env, "WRITGATE_HTTP_KEY="+key)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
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
		return nil, fmt.Errorf("writgate did not start over HTTP: %s", lastLine(stderr.String()))
	}

	// First without the key, to show the lock on the door.
	resp, err := http.Post(base+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "console-agent", Version: "1.0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: base + "/mcp", HTTPClient: &http.Client{Transport: bearer(key)}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cs.Close() }()
	out, err := callTool(cs, tool, args)
	if err != nil {
		return nil, err
	}
	out.Unauthorized = resp.StatusCode
	return out, nil
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// crash sends a refund and kills writgate after the API has made it but
// before the reply gets back, then leaves writgate stopped.
func (c *console) crash(args map[string]any) error {
	if c.tampered != nil {
		return errors.New("the log has a hand edit in it; undo the edit first")
	}
	cs, err := c.session()
	if err != nil {
		return err
	}
	made := c.relay.holdNextWrite()
	go func() {
		_, _ = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_refund", Arguments: args})
	}()
	select {
	case <-made:
	case <-time.After(15 * time.Second):
		c.relay.reset()
		return errors.New("the refund never reached the API")
	}
	_ = c.cmd.Process.Kill()
	_ = c.cs.Close()
	c.cs, c.cmd = nil, nil
	c.relay.reset()
	c.pending = &pendingCall{Tool: "create_refund", Args: args}
	c.restarted, c.asked = false, nil
	return nil
}

// restart starts writgate again, with the API reachable or not. Recovery
// runs as part of starting.
func (c *console) restart(reachable bool) error {
	c.stop()
	c.relay.setDown(!reachable)
	mark := c.relay.mark()
	_, err := c.session()
	c.restarted, c.asked = true, c.relay.since(mark)
	return err
}

var amountField = regexp.MustCompile(`"amount":(\d+)`)

func pounds(minor int) string { return fmt.Sprintf("£%d.%02d", minor/100, minor%100) }

// tamper edits one record of the audit log in place, as someone with access
// to the file could. With seq 0 it picks a record at random, leaving out the
// last one: nothing follows the last record yet, so only the next checkpoint
// would show an edit to it.
func (c *console) tamper(seq int) (*edit, error) {
	if c.tampered != nil {
		return nil, errors.New("the log is already edited")
	}
	c.stop()
	lines, err := c.logLines()
	if err != nil {
		return nil, err
	}
	if seq == 0 && len(lines) > 0 {
		seq = 1 + rand.IntN(max(len(lines)-1, 1))
	}
	if seq < 1 || seq > len(lines) {
		return nil, fmt.Errorf("no record %d", seq)
	}
	old := lines[seq-1]
	e := &edit{Seq: seq, original: old}
	if m := amountField.FindStringSubmatchIndex(old); m != nil {
		var was int
		_, _ = fmt.Sscan(old[m[2]:m[3]], &was)
		now := 1
		if was == 1 {
			now = 2
		}
		lines[seq-1] = old[:m[2]] + fmt.Sprint(now) + old[m[3]:]
		e.What = fmt.Sprintf("an amount of %s now reads %s", pounds(was), pounds(now))
	} else {
		lines[seq-1] = strings.Replace(old, `"tool":"`, `"tool":"x_`, 1)
		e.What = "the tool's name now starts with x_"
	}
	c.tampered = e
	return e, c.writeLog(lines)
}

// restore puts the edited record back.
func (c *console) restore() error {
	if c.tampered == nil {
		return nil
	}
	c.stop()
	lines, err := c.logLines()
	if err != nil {
		return err
	}
	lines[c.tampered.Seq-1] = c.tampered.original
	c.tampered = nil
	return c.writeLog(lines)
}

func (c *console) logLines() ([]string, error) {
	data, err := os.ReadFile(c.logPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil, nil
	}
	return strings.Split(text, "\n"), nil
}

func (c *console) writeLog(lines []string) error {
	return os.WriteFile(c.logPath(), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// apiCall talks to the payments API directly, as the business's own
// systems would, without going through writgate.
func (c *console) apiCall(method, path, idempotencyKey string, body any) (map[string]any, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.api+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// The state the page draws.

type toolView struct {
	Name        string `json:"name"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Description string `json:"description"`
	ReadOnly    bool   `json:"readonly"`
	Allowed     bool   `json:"allowed"`
	Rule        string `json:"rule"`
}

type recordView struct {
	Seq       int             `json:"seq"`
	Time      string          `json:"time"`
	Type      string          `json:"type"`
	IntentSeq int             `json:"intent_seq,omitempty"`
	Tool      string          `json:"tool"`
	Client    string          `json:"client,omitempty"`
	Rule      string          `json:"rule,omitempty"`
	Result    string          `json:"result,omitempty"`
	Error     string          `json:"error,omitempty"`
	Args      json.RawMessage `json:"arguments,omitempty"`
	Request   *requestView    `json:"request,omitempty"`
	Response  *responseView   `json:"response,omitempty"`
	Prev      string          `json:"prev"`
	Hash      string          `json:"hash"`    // of this line, as the next record must carry it
	LinkOK    bool            `json:"link_ok"` // prev matches the line before
	Raw       string          `json:"raw"`
}

type requestView struct {
	Method         string `json:"method"`
	URL            string `json:"url"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

type responseView struct {
	Status int `json:"status"`
}

type verifyView struct {
	OK          bool     `json:"ok"`
	Problems    []string `json:"problems"`
	Unknown     []int    `json:"unknown"`
	Checkpoints int      `json:"checkpoints"`
}

type stateView struct {
	Customer   string           `json:"customer"`
	PolicyText string           `json:"policy_text"`
	Tools      []toolView       `json:"tools"`
	Records    []recordView     `json:"records"`
	Verify     verifyView       `json:"verify"`
	Charges    []map[string]any `json:"charges"`
	Pending    *pendingCall     `json:"pending"`
	Tampered   int              `json:"tampered"`
	Recovery   *recoveryView    `json:"recovery"`
	Reachable  bool             `json:"reachable"`
	Secrets    secretsView      `json:"secrets"`
}

// recoveryView is the evidence for the crash scene, gathered without
// trusting what writgate says about itself.
type recoveryView struct {
	Key       string           `json:"key"`       // the interrupted refund's Idempotency-Key
	Restarted bool             `json:"restarted"` // writgate has started again since the crash
	Asked     []string         `json:"asked"`     // what it sent the API while starting
	Writes    int              `json:"writes"`    // how many of those could change anything
	Held      []map[string]any `json:"held"`      // refunds the API holds under that key, asked directly
	Verify    string           `json:"verify"`    // what `writgate audit verify` prints for this log
}

func (c *console) recovery() *recoveryView {
	key, _ := c.pending.Args["Idempotency-Key"].(string)
	charge, _ := c.pending.Args["charge_id"].(string)
	v := &recoveryView{Key: key, Restarted: c.restarted, Asked: []string{}, Held: []map[string]any{}}
	for _, line := range c.asked {
		v.Asked = append(v.Asked, line)
		if !strings.HasPrefix(line, "GET ") {
			v.Writes++
		}
	}
	if list, err := c.apiCall("GET", "/charges/"+charge+"/refunds?idempotency_key="+url.QueryEscape(key), "", nil); err == nil {
		data, _ := list["data"].([]any)
		for _, item := range data {
			if r, ok := item.(map[string]any); ok {
				v.Held = append(v.Held, r)
			}
		}
	}
	out, _ := exec.Command(c.bin, "audit", "verify", c.logPath()).CombinedOutput()
	v.Verify = strings.ReplaceAll(strings.TrimSpace(string(out)), c.dir+string(filepath.Separator), "")
	return v
}

type secretsView struct {
	KeyHint    string `json:"key_hint"`     // enough of the key to recognise, no more
	InLog      int    `json:"in_log"`       // times the key appears in the audit log and checkpoints
	LogBytes   int    `json:"log_bytes"`    // how much was searched
	APISawKey  bool   `json:"api_saw_key"`  // the API's requests carried the key
	ToolsAsked int    `json:"tools_asked"`  // tools whose inputs include a key or auth field
	Requests   int    `json:"api_requests"` // requests writgate has sent the API
}

func (c *console) state() (*stateView, error) {
	s := &stateView{Customer: c.customer, PolicyText: c.policyText(), Pending: c.pending, Reachable: !c.relay.isDown()}
	if c.tampered != nil {
		s.Tampered = c.tampered.Seq
	}
	if c.pending != nil {
		s.Recovery = c.recovery()
	}
	for _, t := range c.tools {
		d := c.decide(t)
		s.Tools = append(s.Tools, toolView{Name: t.Name(), Method: t.Method, Path: t.Path,
			Description: t.Def.Annotations.Title, ReadOnly: t.ReadOnly(), Allowed: d.Allowed, Rule: d.Rule})
		for name := range t.Args {
			if n := strings.ToLower(name); strings.Contains(n, "authorization") || strings.Contains(n, "api_key") || strings.Contains(n, "apikey") {
				s.Secrets.ToolsAsked++
			}
		}
	}

	lines, err := c.logLines()
	if err != nil {
		return nil, err
	}
	prevHash := ""
	for i, line := range lines {
		var r recordView
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			r = recordView{Seq: i + 1, Type: "unreadable"}
		}
		sum := sha256.Sum256([]byte(line))
		r.Raw, r.Hash = line, "sha256:"+hex.EncodeToString(sum[:])
		r.LinkOK = r.Prev == prevHash
		prevHash = r.Hash
		s.Records = append(s.Records, r)
	}

	logData, _ := os.ReadFile(c.logPath())
	cpData, _ := os.ReadFile(c.checkpointsPath())
	rep, err := audit.Verify(bytes.NewReader(logData), bytes.NewReader(cpData))
	if err != nil {
		s.Verify = verifyView{Problems: []string{err.Error()}}
	} else {
		s.Verify = verifyView{OK: rep.OK(), Checkpoints: rep.Checkpoints, Problems: []string{}, Unknown: []int{}}
		for _, p := range rep.Problems {
			s.Verify.Problems = append(s.Verify.Problems, p.String())
		}
		for _, u := range rep.Unknown {
			s.Verify.Unknown = append(s.Verify.Unknown, int(u.Seq))
		}
	}

	if list, err := c.apiCall("GET", "/charges?customer_id="+c.customer, "", nil); err == nil {
		for _, item := range list["data"].([]any) {
			if ch, ok := item.(map[string]any); ok {
				s.Charges = append(s.Charges, ch)
			}
		}
	}

	seen, requests := c.relay.seen()
	s.Secrets.KeyHint = c.apiKey[:min(len(c.apiKey), 3)] + "…" + c.apiKey[max(len(c.apiKey)-3, 0):]
	s.Secrets.InLog = bytes.Count(logData, []byte(c.apiKey)) + bytes.Count(cpData, []byte(c.apiKey))
	s.Secrets.LogBytes = len(logData) + len(cpData)
	s.Secrets.APISawKey, s.Secrets.Requests = seen, requests
	return s, nil
}
