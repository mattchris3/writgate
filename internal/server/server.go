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
	Logger  *slog.Logger // nil discards logs
}

// gate is what every call goes through.
type gate struct {
	client  *upstream.Client
	policy  *policy.Policy
	audit   *audit.Log
	secrets []string
	logger  *slog.Logger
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
	g := &gate{client: cfg.Client, policy: cfg.Policy, audit: cfg.Audit, secrets: cfg.Secrets, logger: logger}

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
		}
		return result, nil
	}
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
// "claude-code/2.1.0". It is a label, not a verified identity.
func clientName(req *mcp.CallToolRequest) string {
	if req.Session == nil || req.Session.InitializeParams() == nil || req.Session.InitializeParams().ClientInfo == nil {
		return "unknown"
	}
	info := req.Session.InitializeParams().ClientInfo
	if info.Version == "" {
		return info.Name
	}
	return info.Name + "/" + info.Version
}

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
