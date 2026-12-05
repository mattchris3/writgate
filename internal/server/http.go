package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// MCPPath is where the MCP endpoint is served over HTTP.
const MCPPath = "/mcp"

// HealthPath answers 200 without a key, for load balancers and scripts
// that wait for the server to be up. It says nothing about the API.
const HealthPath = "/healthz"

// MinHTTPKey is the shortest key HTTPHandler accepts.
const MinHTTPKey = 16

// HTTPHandler serves srv over Streamable HTTP (docs/SPEC.md section 5).
//
// Every request to MCPPath must carry "Authorization: Bearer <key>". A
// request a browser sends from another site is refused, so a web page
// can't reach a writgate on the visitor's machine or network.
//
// The transport is stateless: each request stands alone and gets a JSON
// response, so any number of instances can sit behind a load balancer. A
// tool call is cancelled when its HTTP request is.
func HTTPHandler(srv *mcp.Server, key string, logger *slog.Logger) (http.Handler, error) {
	if len(key) < MinHTTPKey {
		return nil, fmt.Errorf("the HTTP key must be at least %d characters", MinHTTPKey)
	}
	// Comparing hashes takes the same time whatever the token, so the
	// response time says nothing about the key, not even its length.
	want := sha256.Sum256([]byte(key))
	verify := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		got := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{}, nil
	}

	var h http.Handler = mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			JSONResponse:                 true,
			PropagateRequestCancellation: true,
			Logger:                       logger,
		})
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
