package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const httpKey = "http-key-0123456789"

// withHeaders adds headers to every request, as an agent's HTTP client would.
type withHeaders map[string]string

func (h withHeaders) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h {
		r.Header.Set(k, v)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// startHTTP serves an audited writgate over HTTP and returns its base URL.
func startHTTP(t *testing.T) (*audited, string) {
	t.Helper()
	a := startAudited(t, demo, auditOpts{})
	h, err := HTTPHandler(a.srv, []NamedKey{{Key: httpKey}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return a, ts.URL
}

func TestHTTPCallIsCheckedAndAudited(t *testing.T) {
	a, url := startHTTP(t)
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "http-agent", Version: "3.0"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             url + MCPPath,
		HTTPClient:           &http.Client{Transport: withHeaders{"Authorization": "Bearer " + httpKey, "User-Agent": "agent-ua/1.0"}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	names := strings.Join(listed(t, cs), ",")
	if !strings.Contains(names, "create_refund") || strings.Contains(names, "create_charge") {
		t.Errorf("tools = %s, want the demo policy applied", names)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "create_refund", Arguments: map[string]any{"charge_id": "ch_1", "amount": 500, "Idempotency-Key": "refund-http"}})
	if err != nil || res.IsError {
		t.Fatalf("create_refund: %v %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "create_charge", Arguments: map[string]any{}})
	if err != nil || !res.IsError || text(res) != DeniedMessage("create_charge") {
		t.Fatalf("create_charge: %v %+v", err, res)
	}

	recs := a.records(t)
	if len(recs) != 3 || recs[0].Type != "intent" || recs[1].Type != "outcome" || recs[2].Type != "denied" {
		t.Fatalf("records:\n%s", a.raw(t))
	}
	if recs[0].Client != "http-agent/3.0" || recs[2].Client != "http-agent/3.0" {
		t.Errorf("client = %q and %q", recs[0].Client, recs[2].Client)
	}

	// A client on an older protocol version introduces itself once, and a
	// stateless server doesn't keep that. Its User-Agent labels the call.
	req, err := http.NewRequest("POST", url+MCPPath, strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_charge","arguments":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"Authorization": "Bearer " + httpKey, "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"MCP-Protocol-Version": "2025-06-18", "User-Agent": "agent-ua/1.0",
	} {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if recs = a.records(t); resp.StatusCode != http.StatusOK || len(recs) != 4 || recs[3].Type != "denied" || recs[3].Client != "agent-ua/1.0" {
		t.Errorf("status %d, records:\n%s", resp.StatusCode, a.raw(t))
	}
	if strings.Contains(a.raw(t), httpKey) {
		t.Error("the HTTP key is in the audit log")
	}
}

func TestHTTPRefusals(t *testing.T) {
	a, url := startHTTP(t)
	const list = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	tests := []struct {
		name, method, path, auth, origin, fetchSite string
		want                                        int
	}{
		{name: "no key", method: "POST", path: MCPPath, want: http.StatusUnauthorized},
		{name: "wrong key", method: "POST", path: MCPPath, auth: "Bearer http-key-0123456780", want: http.StatusUnauthorized},
		{name: "a prefix of the key", method: "POST", path: MCPPath, auth: "Bearer http-key", want: http.StatusUnauthorized},
		{name: "the key without Bearer", method: "POST", path: MCPPath, auth: httpKey, want: http.StatusUnauthorized},
		{name: "right key", method: "POST", path: MCPPath, auth: "Bearer " + httpKey, want: http.StatusOK},
		{name: "another site's page, by Origin", method: "POST", path: MCPPath, auth: "Bearer " + httpKey, origin: "https://evil.example", want: http.StatusForbidden},
		{name: "another site's page, by Sec-Fetch-Site", method: "POST", path: MCPPath, auth: "Bearer " + httpKey, fetchSite: "cross-site", want: http.StatusForbidden},
		{name: "GET is not served when stateless", method: "GET", path: MCPPath, auth: "Bearer " + httpKey, want: http.StatusMethodNotAllowed},
		{name: "health needs no key", method: "GET", path: HealthPath, want: http.StatusOK},
		{name: "nothing else is served", method: "GET", path: "/", auth: "Bearer " + httpKey, want: http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(tt.method, url+tt.path, strings.NewReader(list))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			for k, v := range map[string]string{"Authorization": tt.auth, "Origin": tt.origin, "Sec-Fetch-Site": tt.fetchSite} {
				if v != "" {
					req.Header.Set(k, v)
				}
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tt.want {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.want)
			}
		})
	}
	if a.hits() != 0 || a.raw(t) != "" {
		t.Errorf("refused requests reached the API (%d) or the log:\n%s", a.hits(), a.raw(t))
	}
}

func TestHTTPKeyMustBeLong(t *testing.T) {
	if _, err := HTTPHandler(mcp.NewServer(&mcp.Implementation{Name: "t"}, nil), []NamedKey{{Key: "short"}}, nil); err == nil {
		t.Error("a 5-character key was accepted")
	}
}
