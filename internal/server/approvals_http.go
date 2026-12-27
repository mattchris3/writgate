package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
)

// ApprovalsPath is where people list and decide held calls. It is never on
// the address agents use.
const ApprovalsPath = "/approvals"

// approvalView is a held call as a person sees it. The request is the one
// that will be sent, with nothing masked.
type approvalView struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Tool    string `json:"tool"`
	Program string `json:"program,omitempty"` // whose key it came with
	Client  string `json:"client,omitempty"`  // what the agent called itself
	Rule    string `json:"rule"`
	Record  uint64 `json:"record"` // its place in the audit log
	Asked   string `json:"asked"`
	Expires string `json:"expires,omitempty"`
	// ApprovedBefore are the approvals of the same action in the last day.
	ApprovedBefore []before     `json:"approved_before,omitempty"`
	Request        *requestView `json:"request,omitempty"` // left out for one from before a restart
	Decided        string       `json:"decided,omitempty"`
	By             string       `json:"by,omitempty"`
	Reason         string       `json:"reason,omitempty"`
	Answer         string       `json:"answer,omitempty"` // what the agent is told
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
	v := approvalView{ID: h.id(), Status: h.state, Tool: h.record.Tool, Program: h.record.Program, Client: h.record.Client, Rule: h.record.Rule, Record: h.record.Seq,
		Asked: h.record.Time, Expires: h.record.Expires, By: h.by, Reason: h.reason, ApprovedBefore: h.before}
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
func (a *Approvals) Handler(approvers []NamedKey, logger *slog.Logger) (http.Handler, error) {
	if len(approvers) == 0 {
		return nil, errors.New("nobody can approve: no approver keys")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	name := whose(approvers)
	who := func(r *http.Request) string {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return ""
		}
		person, _ := name(token)
		return person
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
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	_, _ = io.WriteString(w, visible(buf.String()))
}

// visible escapes the characters in JSON that don't show, or that change
// how the text around them does, so that a terminal can't mislead the person
// who reads it. The value stays the same.
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 || r != 0x2800 && !unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point) {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, "\\u%04x", u)
		}
	}
	return b.String()
}
