package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
)

// MCPPath is where the MCP endpoint is served over HTTP.
const MCPPath = "/mcp"

// HealthPath answers 200 without a key, for load balancers and scripts
// that wait for the server to be up. It says nothing about the API.
const HealthPath = "/healthz"

// HTTPHandler serves srv over Streamable HTTP (docs/SPEC.md section 5).
//
// Every request to MCPPath must carry "Authorization: Bearer <key>" with
// one of keys, whose name goes in the audit log. A request a browser sends
// from another site is refused, so a web page can't reach a writgate on the
// visitor's machine or network.
//
// The transport is stateless: each request stands alone and gets a JSON
// response, so any number of instances can sit behind a load balancer. A
// tool call is cancelled when its client hangs up or says so.
func HTTPHandler(srv *mcp.Server, keys []NamedKey, logger *slog.Logger) (http.Handler, error) {
	if len(keys) == 0 {
		return nil, errors.New("nobody can call: no HTTP keys")
	}
	for _, k := range keys {
		if len(k.Key) < MinHTTPKey {
			return nil, fmt.Errorf("an HTTP key must be at least %d characters", MinHTTPKey)
		}
	}
	program := whose(keys)
	verify := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		name, ok := program(token)
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: name}, nil
	}

	var h http.Handler = mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			JSONResponse:                 true,
			PropagateRequestCancellation: true,
			Logger:                       logger,
		})
	h = trackCallers(h)
	h = auth.RequireBearerToken(verify, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(h)
	// The Origin check runs first: a cross-site request is refused before
	// its token is looked at.
	h = http.NewCrossOriginProtection().Handler(h)

	mux := http.NewServeMux()
	mux.Handle(MCPPath, h)
	mux.HandleFunc("GET "+HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux, nil
}

// callerHeader ties a tool call to the HTTP request it came in. The SDK
// hands a tool the request's headers but, for clients on a protocol before
// 2026-07-28, not its context, so a client that hangs up goes unnoticed.
const callerHeader = "X-Writgate-Caller"

// maxPeek is the largest message read to learn its id.
const maxPeek = 4 << 20

// waiting is an HTTP request being answered.
type waiting struct {
	ctx    context.Context
	cancel context.CancelFunc
	by     string // the program whose key it came with
	call   string // the JSON-RPC id of a tool call, as it was sent
	host   string // the client's address
	agent  string // and its User-Agent
}

var callers sync.Map // callerHeader's value to *waiting

func trackCallers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		me := &waiting{ctx: ctx, cancel: cancel, host: host, agent: r.UserAgent()}
		if info := auth.TokenInfoFromContext(ctx); info != nil {
			me.by = info.UserID
		}

		data, err := io.ReadAll(io.LimitReader(r.Body, maxPeek))
		body := r.Body
		r = r.Clone(r.Context())
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(data), body), body}
		var msg struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
			Params struct {
				RequestID json.RawMessage `json:"requestId"`
			} `json:"params"`
		}
		if err == nil && json.Unmarshal(data, &msg) == nil {
			switch msg.Method {
			case "tools/call":
				me.call = string(msg.ID)
			case "notifications/cancelled":
				cancelCall(string(msg.Params.RequestID), me)
			}
		}

		id := audit.NewCallID()
		callers.Store(id, me)
		defer callers.Delete(id)
		r.Header.Set(callerHeader, id) // over whatever the client sent
		next.ServeHTTP(w, r)
	})
}

// cancelCall acts on MCP's notifications/cancelled, which arrives as a
// request of its own, so the stateless SDK can't tell what it is about.
// It only reaches calls made with the same key. Clients number their calls
// 1, 2, 3, so two behind one proxy can use the same id. Then nothing is
// cancelled: it could be the other one's refund.
func cancelCall(id string, by *waiting) {
	var found []*waiting
	callers.Range(func(_, v any) bool {
		if c := v.(*waiting); id != "" && c.call == id && c.by == by.by && c.host == by.host {
			found = append(found, c)
		}
		return true
	})
	if len(found) > 1 {
		found = slices.DeleteFunc(found, func(c *waiting) bool { return c.agent != by.agent })
	}
	if len(found) == 1 {
		found[0].cancel()
	}
}

// caller returns a context that is done when the client of a call that came
// over HTTP has stopped waiting, or nil over stdio.
func caller(req *mcp.CallToolRequest) context.Context {
	if req.Extra == nil {
		return nil
	}
	id := req.Extra.Header.Get(callerHeader)
	if id == "" {
		return nil
	}
	if ctx, ok := callers.Load(id); ok {
		return ctx.(*waiting).ctx
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	return gone
}
