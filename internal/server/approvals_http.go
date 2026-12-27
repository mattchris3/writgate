package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
)

// ApprovalsPath is where people list and decide held calls. It is never on
// the address agents use.
const ApprovalsPath = "/approvals"

// Approver is a person who may decide, and their key.
type Approver struct {
	Name string
	Key  string
}

var approverName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// ParseApprovers reads "name=key,name=key". Each person has a key of their
// own, or the log couldn't say who decided. inUse are the keys that may not
// be among them, such as the agent's.
func ParseApprovers(s string, inUse ...string) ([]Approver, error) {
	var out []Approver
	for i, part := range strings.Split(s, ",") {
		name, key, ok := strings.Cut(strings.TrimSpace(part), "=")
		// The text itself isn't repeated: it can be a key.
		switch {
		case !ok || !approverName.MatchString(name):
			return nil, fmt.Errorf("entry %d is not name=key, with a name of letters, digits and . _ @ -", i+1)
		case len(key) < MinHTTPKey:
			return nil, fmt.Errorf("the key of %s must be at least %d characters", name, MinHTTPKey)
		case strings.ContainsFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }):
			return nil, fmt.Errorf("the key of %s has a space or a character outside ASCII", name)
		case slices.Contains(inUse, key):
			return nil, fmt.Errorf("the key of %s is also the agent's key or the API key; approving needs its own", name)
		case slices.ContainsFunc(out, func(a Approver) bool { return strings.EqualFold(a.Name, name) }):
			return nil, fmt.Errorf("%s is listed twice", name)
		case slices.ContainsFunc(out, func(a Approver) bool { return a.Key == key }):
			return nil, fmt.Errorf("%s has the same key as someone else", name)
		}
		out = append(out, Approver{Name: name, Key: key})
	}
	return out, nil
}

// approvalView is a held call as a person sees it. The request is the one
// that will be sent, with nothing masked.
type approvalView struct {
	ID      string       `json:"id"`
	Status  string       `json:"status"`
	Tool    string       `json:"tool"`
	Client  string       `json:"client,omitempty"` // what the agent called itself
	Rule    string       `json:"rule"`
	Record  uint64       `json:"record"` // its place in the audit log
	Asked   string       `json:"asked"`
	Expires string       `json:"expires,omitempty"`
	Request *requestView `json:"request,omitempty"` // left out for one from before a restart
	Decided string       `json:"decided,omitempty"`
	By      string       `json:"by,omitempty"`
	Reason  string       `json:"reason,omitempty"`
	Answer  string       `json:"answer,omitempty"` // what the agent is told
}

type requestView struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    json.RawMessage   `json:"body,omitempty"`
	// NotGiven are the arguments the agent left out, with what the API says
	// about each: leaving out an amount can mean all of it.
	NotGiven map[string]string `json:"not_given,omitempty"`
}

// view describes h. a.mu is held.
func (a *Approvals) view(h *held) approvalView {
	v := approvalView{ID: h.id(), Status: h.state, Tool: h.record.Tool, Client: h.record.Client, Rule: h.record.Rule, Record: h.record.Seq,
		Asked: h.record.Time, Expires: h.record.Expires, By: h.by, Reason: h.reason}
	if p := h.prepared; p != nil {
		v.Request = &requestView{Method: p.Method, URL: p.URL, Headers: map[string]string{}, Body: p.Body, NotGiven: h.tool.NotGiven(p.Args)}
		for name := range p.Header {
			v.Request.Headers[name] = p.Header.Get(name)
		}
	}
	if !h.decided.IsZero() {
		v.Decided = audit.FormatTime(h.decided)
	}
	if h.result != nil && len(h.result.Content) > 0 {
		if t, ok := h.result.Content[0].(*mcp.TextContent); ok {
			v.Answer = t.Text
		}
	}
	return v
}

// Handler serves the approvals to people:
//
//	GET  /approvals               every call held in the last day, newest first (?status=waiting for some)
//	GET  /approvals/{id}          one of them
//	POST /approvals/{id}/approve  send it
//	POST /approvals/{id}/reject   drop it; {"reason": "..."} is optional
//
// Every request must carry the bearer key of one of the approvers.
func (a *Approvals) Handler(approvers []Approver, logger *slog.Logger) (http.Handler, error) {
	if len(approvers) == 0 {
		return nil, errors.New("nobody can approve: no approver keys")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	type hashed struct {
		name string
		sum  [sha256.Size]byte
	}
	var keys []hashed
	for _, p := range approvers {
		keys = append(keys, hashed{p.Name, sha256.Sum256([]byte(p.Key))})
	}
	who := func(r *http.Request) string {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got, name := sha256.Sum256([]byte(token)), ""
		for _, k := range keys { // all of them, so the time says nothing
			if subtle.ConstantTimeCompare(got[:], k.sum[:]) == 1 && ok {
				name = k.name
			}
		}
		return name
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+ApprovalsPath, func(w http.ResponseWriter, r *http.Request) {
		status := r.URL.Query().Get("status")
		list := []approvalView{}
		a.mu.Lock()
		for _, h := range slices.Backward(a.calls) {
			if status == "" || h.state == status {
				list = append(list, a.view(h))
			}
		}
		a.mu.Unlock()
		reply(w, http.StatusOK, map[string]any{"data": list})
	})
	mux.HandleFunc("GET "+ApprovalsPath+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		a.show(w, r.PathValue("id"), nil)
	})
	mux.HandleFunc("POST "+ApprovalsPath+"/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		err := a.Approve(r.Context(), r.PathValue("id"), who(r))
		a.show(w, r.PathValue("id"), err)
	})
	mux.HandleFunc("POST "+ApprovalsPath+"/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		why, err := readReason(http.MaxBytesReader(w, r.Body, 8<<10))
		if err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.show(w, r.PathValue("id"), a.Reject(r.PathValue("id"), who(r), why))
	})

	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" {
			logger.Warn("a request to the approvals without a valid key", "path", audit.Shorten(r.URL.Path, audit.MaxName), "from", r.RemoteAddr)
			w.Header().Set("WWW-Authenticate", "Bearer")
			reply(w, http.StatusUnauthorized, map[string]any{"error": "send an approver's key as a bearer token"})
			return
		}
		mux.ServeHTTP(w, r)
	})
	h = http.NewCrossOriginProtection().Handler(h)

	outer := http.NewServeMux()
	outer.HandleFunc("GET "+HealthPath, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	outer.Handle("/", h)
	return outer, nil
}

// show answers with one approval as it is now, and with err if there is one.
func (a *Approvals) show(w http.ResponseWriter, id string, err error) {
	a.mu.Lock()
	i := slices.IndexFunc(a.calls, func(h *held) bool { return h.id() == id })
	var v approvalView
	if i >= 0 {
		v = a.view(a.calls[i])
	}
	a.mu.Unlock()
	switch {
	case i < 0:
		reply(w, http.StatusNotFound, map[string]any{"error": ErrNoApproval.Error()})
	case errors.Is(err, ErrDecided):
		reply(w, http.StatusConflict, map[string]any{"error": ErrDecided.Error(), "approval": v})
	case err != nil:
		reply(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "approval": v})
	default:
		reply(w, http.StatusOK, v)
	}
}

// readReason reads the optional body of a rejection.
func readReason(r io.Reader) (string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return "", errors.New("the body is too large")
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return "", nil
	}
	var body struct {
		Reason string `json:"reason"`
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil {
		return "", errors.New(`the body must be {"reason": "..."} or empty`)
	}
	why := strings.TrimSpace(body.Reason)
	if utf8.RuneCountInString(why) > maxReason {
		return "", fmt.Errorf("the reason is longer than %d characters", maxReason)
	}
	return why, nil
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store") // customer data
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
