// Package upstream turns a tool call into an HTTP request to the API behind
// writgate, and the HTTP response back into an MCP tool result
// (docs/SPEC.md section 3).
//
// A call happens in three steps so the audit log can sit between them:
// Prepare validates the arguments and builds the request without sending
// it (the audit "intent" is written from it), Send performs it, and Result
// maps the response (the audit "outcome" is written alongside).
package upstream

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/secret"
	"github.com/mattchris3/writgate/internal/tools"
)

// MaxResponseBytes caps how much of an upstream response is read.
const MaxResponseBytes = 10 << 20

// The longest URL and header value sent. Servers commonly refuse anything
// longer, and both are written to the audit log whole.
const (
	MaxURL    = 16 << 10
	MaxHeader = 8 << 10
)

// Client sends tool calls to one upstream API.
type Client struct {
	base   *url.URL
	apiKey string
	http   *http.Client
	agent  string
}

// Options configures a Client.
type Options struct {
	// APIKey is sent as "Authorization: Bearer <key>". It comes from
	// writgate's environment and never from the agent.
	APIKey string
	// Timeout bounds each upstream request. Zero means 30 seconds.
	Timeout time.Duration
	// UserAgent is sent with every request.
	UserAgent string
}

// New returns a Client for the API at baseURL, e.g. "https://api.example.com/v1".
func New(baseURL string, opts Options) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("upstream URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("upstream URL %q must be an absolute http(s) URL", baseURL)
	}
	if u.User != nil {
		return nil, errors.New("upstream URL must not contain credentials; set the API key in the environment")
	}
	if strings.ContainsFunc(opts.APIKey, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return nil, errors.New("the upstream API key holds a space, a line break or another character that can't be sent in a header")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawQuery, u.Fragment = "", ""
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	return &Client{
		base:   u,
		apiKey: opts.APIKey,
		agent:  opts.UserAgent,
		http: &http.Client{
			Timeout: timeout,
			// Never follow redirects: a redirect could send the call, or the
			// key, somewhere the operator didn't configure.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Redacted stands in for a sensitive value wherever a request or response
// is written down.
const Redacted = "[redacted]"

// Prepared is a validated request that has not been sent. It holds no
// credentials. URL can still hold sensitive argument values; SafeURL is
// the one to write down.
type Prepared struct {
	Tool           *tools.Tool
	Args           map[string]any
	Method         string
	Path           string // the resolved path, e.g. "/charges/ch_1/refunds"
	URL            string // full URL, without credentials
	SafeURL        string // URL with the values of sensitive arguments replaced by Redacted
	Header         http.Header
	Body           []byte // nil when there is no body
	IdempotencyKey string // empty when the call has none
	SafeKey        string // IdempotencyKey, or Redacted when it is sensitive
}

// Call is the whole call for a server with no audit log: Prepare, Send, Result.
func (c *Client) Call(ctx context.Context, t *tools.Tool, rawArgs json.RawMessage) *mcp.CallToolResult {
	p, errRes := c.Prepare(t, rawArgs)
	if errRes != nil {
		return errRes
	}
	resp, err := c.Send(ctx, p)
	return c.Result(p, resp, err)
}

// Prepare validates the arguments against the tool's input schema and
// builds the request. On invalid arguments it returns an error result and
// nothing is sent.
func (c *Client) Prepare(t *tools.Tool, rawArgs json.RawMessage) (*Prepared, *mcp.CallToolResult) {
	// Decode twice: once into plain values for schema validation, and once
	// with json.Number so large integers (minor-unit amounts, ids) reach the
	// API digit for digit instead of through a float64.
	args, exact := map[string]any{}, map[string]any{}
	if trimmed := bytes.TrimSpace(rawArgs); len(trimmed) > 0 && string(trimmed) != "null" {
		if err := json.Unmarshal(trimmed, &args); err != nil {
			return nil, errorResult("Invalid arguments, request not sent: arguments must be a JSON object")
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&exact); err != nil {
			return nil, errorResult("Invalid arguments, request not sent: arguments must be a JSON object")
		}
	}
	if err := t.Input.Validate(args); err != nil {
		return nil, errorResult("Invalid arguments, request not sent: %v", err)
	}

	path, safePath := t.Path, t.Path
	query, safeQuery := url.Values{}, url.Values{}
	header := http.Header{}
	fields := map[string]any{}
	var whole any
	hasBody := false
	for name, v := range exact {
		arg, ok := t.Args[name]
		if !ok {
			continue // the schema forbids extra properties, so this can't happen
		}
		switch arg.In {
		case tools.InPath:
			if err := checkSegment(scalar(v)); err != nil {
				return nil, errorResult("Invalid arguments, request not sent: %s %v", name, err)
			}
			seg := url.PathEscape(scalar(v))
			path = strings.ReplaceAll(path, "{"+arg.Name+"}", seg)
			if t.Sensitive[name] {
				seg = Redacted
			}
			safePath = strings.ReplaceAll(safePath, "{"+arg.Name+"}", seg)
		case tools.InQuery:
			items, isList := v.([]any)
			if !isList {
				items = []any{v}
			}
			for _, item := range items {
				query.Add(arg.Name, scalar(item))
				if t.Sensitive[name] {
					safeQuery.Add(arg.Name, Redacted)
				} else {
					safeQuery.Add(arg.Name, scalar(item))
				}
			}
		case tools.InHeader:
			if len(scalar(v)) > MaxHeader {
				return nil, errorResult("Invalid arguments, request not sent: %s is longer than %d bytes", name, MaxHeader)
			}
			if err := checkHeader(scalar(v)); err != nil {
				return nil, errorResult("Invalid arguments, request not sent: %s %v", name, err)
			}
			header.Set(arg.Name, scalar(v))
		case tools.InBodyField:
			fields[arg.Name] = v
			hasBody = true
		case tools.InBody:
			whole = v
			hasBody = true
		}
	}

	var body []byte
	if hasBody || t.BodyRequired {
		payload := any(fields)
		if whole != nil {
			payload = whole
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, errorResult("Invalid arguments, request not sent: %v", err)
		}
		body = b
		header.Set("Content-Type", "application/json")
	}
	header.Set("Accept", "application/json")

	// path is already escaped segment by segment, so join strings rather
	// than going through url.URL.Path, which would escape it again.
	full, safe := c.base.String()+path, c.base.String()+safePath
	if len(query) > 0 {
		full += "?" + query.Encode()
		// Keep the marker readable instead of percent-encoded.
		safe += "?" + strings.ReplaceAll(safeQuery.Encode(), url.QueryEscape(Redacted), Redacted)
	}

	if len(full) > MaxURL {
		return nil, errorResult("Invalid arguments, request not sent: the URL would be longer than %d bytes", MaxURL)
	}

	key, hidden := t.Key(exact)
	safeKey := key
	if hidden {
		safeKey = Redacted
	}
	return &Prepared{
		Tool:           t,
		Args:           args,
		Method:         t.Method,
		Path:           path,
		URL:            full,
		SafeURL:        safe,
		Header:         header,
		Body:           body,
		IdempotencyKey: key,
		SafeKey:        safeKey,
	}, nil
}

// checkSegment refuses a path argument that could lead the request to a
// different operation than the one the policy allowed. The argument is
// escaped before it is sent, but many servers decode "%2F" back to "/"
// before they pick a route, and proxies resolve "..". So a value must stay
// one segment however often it is decoded.
func checkSegment(v string) error {
	for {
		if strings.ContainsAny(v, `/\`) {
			return errors.New(`must not contain "/" or "\"`)
		}
		if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return errors.New("must not contain control characters")
		}
		// Some servers drop everything from ";" on before resolving "..".
		head, _, _ := strings.Cut(v, ";")
		if head = strings.TrimSpace(head); head == "" || isDots(head) {
			return errors.New(`must not be empty, "." or ".."`)
		}
		decoded := unescape(v)
		if decoded == v {
			return nil
		}
		v = decoded
	}
}

// unescape decodes every "%xx" and leaves a broken one as it is, the way
// lenient servers do.
func unescape(v string) string {
	var out strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '%' && i+2 < len(v) {
			if b, err := strconv.ParseUint(v[i+1:i+3], 16, 8); err == nil {
				out.WriteByte(byte(b))
				i += 2
				continue
			}
		}
		out.WriteByte(v[i])
	}
	return out.String()
}

// checkHeader refuses a value that would not arrive as given. HTTP drops
// spaces at the ends, and servers disagree on how to read letters outside
// ASCII, so recovery would look for another key than the API stored.
// Control characters can't be sent at all.
func checkHeader(v string) error {
	if strings.Trim(v, " \t") != v {
		return errors.New("must not start or end with a space")
	}
	if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) {
		return errors.New("must not contain control characters")
	}
	if strings.ContainsFunc(v, func(r rune) bool { return r > 0x7f }) {
		return errors.New("must contain only ASCII characters, because it is sent in a header")
	}
	return nil
}

func isDots(s string) bool { return s == "." || s == ".." }

// Response is what came back from the upstream API.
type Response struct {
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool // the body was longer than MaxResponseBytes
	Duration  time.Duration
}

// Send performs a prepared request. An error means no response came back
// (the API was unreachable, the request timed out or was cancelled), so the
// call's result is unknown.
func (c *Client) Send(ctx context.Context, p *Prepared) (*Response, error) {
	var body io.Reader
	if p.Body != nil {
		body = bytes.NewReader(p.Body)
	}
	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL, body)
	if err != nil {
		return nil, err
	}
	req.Header = p.Header.Clone()
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	if c.agent != "" {
		req.Header.Set("User-Agent", c.agent)
	}

	connected := false
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected = true }}))
	start := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		// Go may have encoded the address again. As it was given, the
		// caller can find it in the text and swap in SafeURL.
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			ue.URL = p.URL
		}
		if !connected {
			return nil, &NotSentError{err}
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	r := &Response{Status: resp.StatusCode, Header: resp.Header, Body: b, Duration: time.Since(start)}
	if len(b) > MaxResponseBytes {
		r.Body, r.Truncated = b[:MaxResponseBytes], true
	}
	return r, nil
}

// NotSentError says that no connection to the API was made, so nothing can
// have happened there.
type NotSentError struct{ err error }

func (e *NotSentError) Error() string { return e.err.Error() }

// Unwrap returns the reason.
func (e *NotSentError) Unwrap() error { return e.err }

// Sign returns a keyed hash of what a call does that only holders of the
// API key can check a guess against, or "" when there is no key. It starts
// with a hash of the key and of the tool's shape: once either has changed,
// two hashes that differ say nothing.
func (c *Client) Sign(t *tools.Tool, action tools.Action) string {
	if c.apiKey == "" {
		return ""
	}
	mac := func(s string) []byte {
		h := hmac.New(sha256.New, []byte(c.apiKey))
		h.Write([]byte(s))
		return h.Sum(nil)
	}
	return fmt.Sprintf("hmac-%x:%x", mac("key\x00" + t.Shape())[:4], mac("action\x00"+action.String()))
}

// Signed reports whether a hash was made by Sign with this client's key,
// when the tool was as it is now.
func (c *Client) Signed(t *tools.Tool, hash string) bool {
	prefix, _, ok := strings.Cut(hash, ":")
	mine, _, _ := strings.Cut(c.Sign(t, nil), ":")
	return ok && mine != "" && prefix == mine
}

// Uncertain reports whether a response leaves open if a write happened. A
// gateway answers 502 or 504 when it lost the API's reply, and a 500 can
// come after the change was saved. A redirect isn't followed, and may point
// at what was made.
func Uncertain(t *tools.Tool, status int) bool {
	return !t.ReadOnly() && (status >= 500 || status == http.StatusRequestTimeout || status >= 300 && status <= 399)
}

const unknownAdvice = "The result is unknown; check before retrying, and reuse the same Idempotency-Key if you retry."

// Result maps an upstream response, or the error from Send, to a tool
// result. The API key is removed from it, in case the API repeats the
// request in its answer.
func (c *Client) Result(p *Prepared, resp *Response, sendErr error) *mcp.CallToolResult {
	if resp != nil {
		clean := *resp
		clean.Body = []byte(secret.Scrub(string(resp.Body), c.apiKey, Redacted))
		resp = &clean
	}
	return result(p, resp, sendErr)
}

func result(p *Prepared, resp *Response, sendErr error) *mcp.CallToolResult {
	call := p.Method + " " + p.Path
	if notSent := (*NotSentError)(nil); errors.As(sendErr, &notSent) {
		return errorResult("Could not connect to the API for %s: %v. Nothing was sent.", call, sendErr)
	}
	if sendErr != nil {
		return errorResult("Upstream unreachable for %s: %v. %s", call, sendErr, unknownAdvice)
	}
	status := fmt.Sprintf("HTTP %d %s from %s", resp.Status, http.StatusText(resp.Status), call)

	if resp.Status < 200 || resp.Status > 299 {
		detail := strings.TrimSpace(string(resp.Body))
		if resp.Status == http.StatusUnprocessableEntity {
			if flat, ok := fastAPIDetail(resp.Body); ok {
				detail = flat
			}
		}
		text := status
		if detail != "" {
			text += ": " + detail
		}
		if Uncertain(p.Tool, resp.Status) {
			text += "\n" + unknownAdvice
		}
		return errorResult("%s", text)
	}

	if len(bytes.TrimSpace(resp.Body)) == 0 {
		return textResult(status + " (no body)")
	}
	if resp.Truncated {
		return errorResult("%s: the response was larger than %d bytes and was cut off", status, MaxResponseBytes)
	}
	res := textResult(string(resp.Body))
	// Also as an object, for clients that read that. Numbers are kept digit
	// for digit: an id above 2^53 changes in a float64.
	var structured map[string]any
	dec := json.NewDecoder(bytes.NewReader(resp.Body))
	dec.UseNumber()
	if dec.Decode(&structured) == nil && structured != nil && json.Valid(resp.Body) {
		res.StructuredContent = structured
	}
	return res
}

// fastAPIDetail flattens FastAPI's 422 body to "loc: msg; loc: msg".
func fastAPIDetail(b []byte) (string, bool) {
	var v struct {
		Detail []struct {
			Loc []any  `json:"loc"`
			Msg string `json:"msg"`
		} `json:"detail"`
	}
	if json.Unmarshal(b, &v) != nil || len(v.Detail) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(v.Detail))
	for _, d := range v.Detail {
		loc := make([]string, 0, len(d.Loc))
		for _, l := range d.Loc {
			loc = append(loc, fmt.Sprint(l))
		}
		parts = append(parts, strings.Join(loc, ".")+": "+d.Msg)
	}
	return strings.Join(parts, "; "), true
}

// scalar formats one argument value for a path, query or header.
func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func errorResult(format string, a ...any) *mcp.CallToolResult {
	r := textResult(fmt.Sprintf(format, a...))
	r.IsError = true
	return r
}
