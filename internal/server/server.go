// Package server serves a set of tools as an MCP server. It enforces the
// permission decision for every tool: denied tools are left out of
// tools/list, and a call that names one anyway gets a denial result
// without any upstream request (docs/SPEC.md section 4). Every call is
// written to the audit log (section 6).
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/policy"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

// Config is what New needs.
type Config struct {
	Name    string // server name reported to clients
	Version string
	Tools   []*tools.Tool
	Client  *upstream.Client
	Policy  *policy.Policy
	Audit   *audit.Log // nil serves without an audit log, for tests
	// Secrets are values to keep out of the audit log wherever they appear,
	// such as the upstream API key.
	Secrets []string
	// Unresolved are the intent records of calls whose result is still
	// unknown after recovery. Each blocks a new attempt at the same action
	// under a different Idempotency-Key.
	Unresolved []audit.Record
	Logger     *slog.Logger // nil discards logs
}

// gate is what every call goes through.
type gate struct {
	client  *upstream.Client
	policy  *policy.Policy
	audit   *audit.Log
	secrets []string
	logger  *slog.Logger

	mu         sync.Mutex
	unresolved map[string]unresolved // by action
}

// unresolved is a call whose result is unknown.
type unresolved struct {
	seq    uint64 // of its intent
	callID string
	key    string // its Idempotency-Key
}

// action identifies what a call does, whatever key it carries: the tool
// and its arguments without the Idempotency-Key. args are the redacted
// arguments as written to the log, so a new call can be compared with a
// call read back from it.
func action(t *tools.Tool, args []byte) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(args, &m) != nil {
		return t.Name() + " " + string(args)
	}
	for name, arg := range t.Args {
		if arg.In == tools.InHeader && strings.EqualFold(arg.Name, upstream.IdempotencyHeader) {
			delete(m, name)
		}
	}
	rest, _ := json.Marshal(m) // keys sorted
	return t.Name() + " " + string(rest)
}

// UnresolvedMessage is the result text for a call refused because an
// earlier attempt at the same action has an unknown result.
func UnresolvedMessage(tool, key string) string {
	return fmt.Sprintf("Refused by writgate: an earlier %s with the same arguments has an unknown result, so it may already have happened. "+
		"Retry with the same Idempotency-Key (%s), which cannot apply it twice, or ask an operator to run `writgate audit recover`. Request not sent.", tool, key)
}

// New builds the MCP server. Decisions are made once, at startup: one
// policy per instance, so they can't change while it runs.
func New(cfg Config) (*mcp.Server, error) {
	if cfg.Client == nil || cfg.Policy == nil {
		return nil, fmt.Errorf("server: Client and Policy are required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	g := &gate{client: cfg.Client, policy: cfg.Policy, audit: cfg.Audit, secrets: cfg.Secrets, logger: logger, unresolved: map[string]unresolved{}}
	byName := map[string]*tools.Tool{}
	for _, t := range cfg.Tools {
		byName[t.Name()] = t
	}
	for _, intent := range cfg.Unresolved {
		if t, ok := byName[intent.Tool]; ok && !t.ReadOnly() && intent.Request != nil {
			g.unresolved[action(t, intent.Arguments)] = unresolved{seq: intent.Seq, callID: intent.CallID, key: intent.Request.IdempotencyKey}
		}
	}

	s := mcp.NewServer(&mcp.Implementation{Name: cfg.Name, Version: cfg.Version}, &mcp.ServerOptions{Logger: logger})
	known := map[string]*tools.Tool{}
	denied := map[string]policy.Decision{}
	for _, t := range cfg.Tools {
		known[t.Name()] = t
		d := cfg.Policy.Decide(t)
		if !d.Allowed {
			denied[t.Name()] = d
			logger.Info("tool hidden by policy", "tool", t.Name(), "rule", d.Rule)
			continue
		}
		s.AddTool(t.Def, g.handler(t, d))
		logger.Info("tool served", "tool", t.Name(), "rule", d.Rule)
	}
	s.AddReceivingMiddleware(g.denyHidden(known, denied))
	return s, nil
}

// DeniedMessage is the result text for a call to a tool the policy denies.
func DeniedMessage(tool string) string {
	return fmt.Sprintf("Denied by writgate policy: %s is not allowed", tool)
}

// Result texts for a call refused because of the audit log.
const (
	StoppedMessage = "Refused by writgate: the audit log has failed, so no calls are accepted until an operator restarts writgate. Request not sent."
	refusedMessage = "Refused by writgate: the call could not be written to the audit log. Request not sent."
)

// handler runs an allowed call: intent record, upstream request, outcome
// record.
func (g *gate) handler(t *tools.Tool, d policy.Decision) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if g.audit == nil {
			return g.client.Call(ctx, t, req.Params.Arguments), nil
		}
		if g.audit.Err() != nil {
			return refusal(StoppedMessage), nil
		}
		red := audit.NewRedactor(t.Sensitive, g.secrets...)
		intent := &audit.Record{
			Type:      audit.TypeIntent,
			CallID:    audit.NewCallID(),
			Client:    clientName(req),
			Tool:      t.Name(),
			Arguments: arguments(red, req.Params.Arguments),
			Rule:      d.Rule,
			Policy:    g.policy.Digest,
		}
		p, invalid := g.client.Prepare(t, req.Params.Arguments)
		if p != nil {
			if p.SafeURL != p.URL {
				red.Mark("request.url")
			}
			intent.Request = &audit.Request{
				Method:         p.Method,
				URL:            red.Text("request.url", p.SafeURL),
				IdempotencyKey: red.Text("request.idempotency_key", p.IdempotencyKey),
			}
		}
		intent.Redacted = red.TakePaths()

		// A write is refused while an earlier attempt at the same action
		// is unresolved, unless it reuses that attempt's key: the API then
		// answers with the first result instead of applying it again.
		act, key := "", ""
		if !t.ReadOnly() && p != nil {
			act, key = action(t, intent.Arguments), intent.Request.IdempotencyKey
			g.mu.Lock()
			earlier, blocked := g.unresolved[act]
			g.mu.Unlock()
			if blocked && (key == "" || key != earlier.key) {
				intent.Type, intent.Request = audit.TypeDenied, nil
				intent.Rule = fmt.Sprintf("unresolved call: record %d", earlier.seq)
				g.logger.Warn("call refused: an earlier attempt is unresolved", "tool", t.Name(), "record", earlier.seq)
				if _, err := g.audit.Append(intent, true); err != nil {
					g.logger.Error("audit log failed; refusing calls", "tool", t.Name(), "err", err)
				}
				return refusal(UnresolvedMessage(t.Name(), earlier.key)), nil
			}
		}

		// The intent must be safely stored before anything is sent. If it
		// can't be, the call is refused.
		seq, err := g.audit.Append(intent, true)
		if err != nil {
			g.logger.Error("audit log failed; refusing calls", "tool", t.Name(), "err", err)
			return refusal(refusedMessage), nil
		}

		outcome := &audit.Record{Type: audit.TypeOutcome, CallID: intent.CallID, IntentSeq: seq, Tool: t.Name()}
		var result *mcp.CallToolResult
		if invalid != nil {
			outcome.Result = audit.ResultNotSent
			outcome.Error = red.Text("error", resultText(invalid))
			result = invalid
		} else {
			start := time.Now()
			resp, sendErr := g.client.Send(ctx, p)
			ms := time.Since(start).Milliseconds()
			outcome.Duration = &ms
			if sendErr != nil {
				outcome.Result = audit.ResultUnknown
				outcome.Error = red.Text("error", strings.ReplaceAll(sendErr.Error(), p.URL, p.SafeURL))
			} else {
				outcome.Result = audit.ResultCompleted
				outcome.Response = red.Response(resp.Status, resp.Body, resp.Truncated)
			}
			result = upstream.Result(p, resp, sendErr)
		}
		outcome.Redacted = red.TakePaths()

		// The outcome doesn't wait for the disk: if it is lost, the intent
		// is left without one and recovery checks the call. If it can't be
		// written at all, the agent still gets the real result, because an
		// error here would invite a retry of a call that already happened.
		// The log is then stopped, so the next call is refused.
		if _, err := g.audit.Append(outcome, false); err != nil {
			g.logger.Error("audit log failed after a call was made; its result is not recorded and no more calls are accepted",
				"tool", t.Name(), "call_id", intent.CallID, "intent_seq", seq, "err", err)
			return result, nil
		}
		if act != "" {
			g.settle(act, key, intent, outcome)
		}
		return result, nil
	}
}

// settle keeps the unresolved calls up to date after a write.
func (g *gate) settle(act, key string, intent, outcome *audit.Record) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if outcome.Result == audit.ResultUnknown {
		if _, already := g.unresolved[act]; !already {
			g.unresolved[act] = unresolved{seq: intent.Seq, callID: intent.CallID, key: key}
		}
		return
	}
	// A retry with the same key that the API accepted settles the earlier
	// attempt: whichever of the two reached it, it was applied once.
	earlier, ok := g.unresolved[act]
	if !ok || outcome.Response == nil || outcome.Response.Status < 200 || outcome.Response.Status > 299 {
		return
	}
	rec := &audit.Record{
		Type: audit.TypeRecovered, CallID: earlier.callID, IntentSeq: earlier.seq, Tool: intent.Tool,
		Result: audit.ResultApplied,
		Error:  fmt.Sprintf("settled by record %d, a retry with the same Idempotency-Key that the API accepted", outcome.Seq),
	}
	if _, err := g.audit.Append(rec, true); err != nil {
		g.logger.Error("audit log failed; refusing calls", "tool", intent.Tool, "err", err)
		return
	}
	delete(g.unresolved, act)
}

// denyHidden answers a tools/call for a hidden tool with a denial result,
// instead of the SDK's "unknown tool" protocol error, so the agent gets a
// clear reason, and writes the attempt to the audit log. A call to a tool
// that doesn't exist at all is logged too, then left to the SDK.
func (g *gate) denyHidden(known map[string]*tools.Tool, denied map[string]policy.Decision) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			call, ok := req.(*mcp.CallToolRequest)
			if method != "tools/call" || !ok {
				return next(ctx, method, req)
			}
			name := call.Params.Name
			t, exists := known[name]
			d, isDenied := denied[name]
			if exists && !isDenied {
				return next(ctx, method, req)
			}
			rec := &audit.Record{Type: audit.TypeDenied, CallID: audit.NewCallID(), Client: clientName(call), Tool: name, Policy: g.policy.Digest}
			if exists {
				red := audit.NewRedactor(t.Sensitive, g.secrets...)
				rec.Arguments = arguments(red, call.Params.Arguments)
				rec.Rule = d.Rule
				rec.Redacted = red.TakePaths()
			} else {
				// Nothing says which of an unknown tool's arguments are
				// sensitive, so none are written.
				rec.Rule = "unknown tool"
			}
			g.logger.Warn("call denied", "tool", name, "rule", rec.Rule)
			if g.audit != nil {
				if _, err := g.audit.Append(rec, true); err != nil {
					g.logger.Error("audit log failed; refusing calls", "tool", name, "err", err)
				}
			}
			if !exists {
				return next(ctx, method, req)
			}
			return refusal(DeniedMessage(name)), nil
		}
	}
}

// arguments returns the agent's arguments, redacted, for a record. Input
// that isn't JSON is written as a JSON string.
func arguments(red *audit.Redactor, raw []byte) []byte {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if out, ok := red.JSON("arguments", raw); ok {
		return out
	}
	quoted, _ := json.Marshal(string(raw))
	out, _ := red.JSON("arguments", quoted)
	return out
}

// clientName is the MCP client as it introduced itself, e.g.
// "claude-code/2.1.0". It is a label, not a verified identity. Over
// stateless HTTP a call arrives without that introduction, so the
// User-Agent header stands in.
func clientName(req *mcp.CallToolRequest) string {
	if req.Session != nil && req.Session.InitializeParams() != nil && req.Session.InitializeParams().ClientInfo != nil {
		if info := req.Session.InitializeParams().ClientInfo; info.Name != "" {
			if info.Version == "" {
				return info.Name
			}
			return info.Name + "/" + info.Version
		}
	}
	if req.Extra != nil {
		if ua := req.Extra.Header.Get("User-Agent"); ua != "" {
			return ua[:min(len(ua), maxClientName)]
		}
	}
	return "unknown"
}

// maxClientName caps a User-Agent used as the client label.
const maxClientName = 100

func refusal(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func resultText(r *mcp.CallToolResult) string {
	for _, c := range r.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			return t.Text
		}
	}
	return ""
}
