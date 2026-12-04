// Package recovery settles calls whose result the audit log doesn't know
// (docs/SPEC.md section 6): an intent with no outcome because writgate
// stopped in between, or an outcome saying no response came back.
//
// For each one it asks the API, read-only, whether it has a result for the
// call's Idempotency-Key, and writes the answer as a "recovered" record.
// The API is the source of truth; the key is how the call is found in it.
package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

// Pending reads an audit log and returns the intent records of the calls
// whose result is unknown, oldest first.
func Pending(path string) ([]audit.Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = f.Close() }()
	rep, err := audit.Verify(f, nil)
	if err != nil {
		return nil, err
	}
	return rep.Unknown, nil
}

// Recoverer settles calls against one API.
type Recoverer struct {
	Client  *upstream.Client
	Tools   []*tools.Tool
	Log     *audit.Log
	Secrets []string // values to keep out of the log, such as the API key
}

// Settled is what recovery found for one call.
type Settled struct {
	Intent audit.Record
	Result string // audit.ResultApplied, ResultNotApplied or ResultUnknown
	Detail string // how it was settled, or why it couldn't be
}

// Run settles each pending call and writes a recovered record for it. A
// call that can't be settled gets a record too, with the reason, and is
// tried again on the next run. The error is a failed audit write, which
// stops the run.
func (r *Recoverer) Run(ctx context.Context, pending []audit.Record) ([]Settled, error) {
	byName := map[string]*tools.Tool{}
	for _, t := range r.Tools {
		byName[t.Name()] = t
	}
	var out []Settled
	for _, intent := range pending {
		rec := &audit.Record{Type: audit.TypeRecovered, CallID: intent.CallID, IntentSeq: intent.Seq, Tool: intent.Tool}
		r.settle(ctx, byName, intent, rec)
		if _, err := r.Log.Append(rec, true); err != nil {
			return out, err
		}
		out = append(out, Settled{Intent: intent, Result: rec.Result, Detail: rec.Error})
	}
	return out, nil
}

// settle fills in rec for one call.
func (r *Recoverer) settle(ctx context.Context, byName map[string]*tools.Tool, intent audit.Record, rec *audit.Record) {
	unknown := func(format string, a ...any) {
		rec.Result, rec.Error = audit.ResultUnknown, fmt.Sprintf(format, a...)
	}
	t, ok := byName[intent.Tool]
	switch {
	case !ok:
		unknown("%s is not a tool in this spec", intent.Tool)
		return
	case intent.Request == nil:
		rec.Result, rec.Error = audit.ResultNotApplied, "no request was built for this call, so nothing was sent"
		return
	case t.ReadOnly():
		rec.Result, rec.Error = audit.ResultNotApplied, "a read-only call changes nothing"
		return
	case intent.Request.IdempotencyKey == "":
		unknown("the call had no Idempotency-Key to look it up by")
		return
	case t.Lookup == "":
		unknown("the spec names no lookup for %s (x-writgate-lookup)", t.Name())
		return
	}
	lookup := byName[t.Lookup] // tools.Build checked it exists
	key := intent.Request.IdempotencyKey

	// The lookup gets the arguments it shares with the call, e.g. charge_id.
	var sent map[string]json.RawMessage
	_ = json.Unmarshal(intent.Arguments, &sent)
	args := map[string]json.RawMessage{}
	for name := range lookup.Args {
		v, shared := sent[name]
		if !shared || name == tools.LookupKeyArg {
			continue
		}
		if string(v) == `"`+audit.Marker+`"` {
			unknown("the lookup needs %s, which was redacted in the log", name)
			return
		}
		args[name] = v
	}
	quoted, _ := json.Marshal(key)
	args[tools.LookupKeyArg] = quoted
	raw, _ := json.Marshal(args)

	p, invalid := r.Client.Prepare(lookup, raw)
	if invalid != nil {
		unknown("the lookup %s could not be built from the call's arguments", lookup.Name())
		return
	}
	red := audit.NewRedactor(merge(t.Sensitive, lookup.Sensitive), r.Secrets...)
	rec.Request = &audit.Request{Method: p.Method, URL: red.Text("request.url", p.SafeURL)}
	resp, err := r.Client.Send(ctx, p)
	if err != nil {
		unknown("the lookup got no response: %s", red.Text("error", strings.ReplaceAll(err.Error(), p.URL, p.SafeURL)))
		rec.Redacted = red.TakePaths()
		return
	}
	rec.Result, rec.Error = found(resp, key)
	rec.Response = red.Response(resp.Status, resp.Body, resp.Truncated)
	rec.Redacted = red.TakePaths()
}

// found reads a lookup response. The call was applied only if a returned
// object carries the same idempotency key: an API that ignored the search
// parameter and returned everything must not count as a match.
func found(resp *upstream.Response, key string) (result, detail string) {
	if resp.Status == http.StatusNotFound {
		return audit.ResultNotApplied, "the lookup returned 404"
	}
	if resp.Status < 200 || resp.Status > 299 {
		return audit.ResultUnknown, fmt.Sprintf("the lookup returned HTTP %d", resp.Status)
	}
	var items []json.RawMessage
	if json.Unmarshal(resp.Body, &items) != nil {
		var page struct {
			Data *[]json.RawMessage `json:"data"`
		}
		if json.Unmarshal(resp.Body, &page) != nil || page.Data == nil {
			return audit.ResultUnknown, `the lookup's response is not a list, or an object with a "data" list`
		}
		items = *page.Data
	}
	if resp.Truncated {
		return audit.ResultUnknown, "the lookup's response was too large to read"
	}
	for _, item := range items {
		var obj struct {
			ID  json.RawMessage `json:"id"`
			Key *string         `json:"idempotency_key"`
		}
		if json.Unmarshal(item, &obj) == nil && obj.Key != nil && *obj.Key == key {
			if id := bytes.Trim(obj.ID, `"`); len(id) > 0 {
				return audit.ResultApplied, fmt.Sprintf("the API has %s for this Idempotency-Key", id)
			}
			return audit.ResultApplied, "the API has a result for this Idempotency-Key"
		}
	}
	if len(items) == 0 {
		return audit.ResultNotApplied, "the API has nothing for this Idempotency-Key"
	}
	return audit.ResultUnknown, "the lookup returned results, but none shows this Idempotency-Key"
}

func merge(a, b map[string]bool) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}
