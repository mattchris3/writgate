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
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/decimal"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

// Pending reads an audit log and returns the intent records of the calls
// whose result is unknown, oldest first.
func Pending(log audit.Source) ([]audit.Record, error) {
	rep, err := read(log)
	if err != nil {
		return nil, err
	}
	return rep.Unknown, nil
}

// History reads an audit log and returns the calls that recovery found
// applied after an agent was told "unknown", or nothing at all, and the
// calls that used up an Idempotency-Key.
func History(log audit.Source) (found []audit.Found, spent []audit.Record, err error) {
	rep, err := read(log)
	if err != nil {
		return nil, nil, err
	}
	return rep.Found, rep.Spent, nil
}

// Approvals reads an audit log and returns the calls that were held for a
// person.
func Approvals(log audit.Source) ([]audit.Approval, error) {
	rep, err := read(log)
	if err != nil {
		return nil, err
	}
	return rep.Approvals, nil
}

func read(log audit.Source) (*audit.Report, error) {
	f, err := log.Open()
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = f.Close() }()
	return audit.Verify(f, nil)
}

// Recoverer settles calls against one API.
type Recoverer struct {
	Client  *upstream.Client
	Tools   []*tools.Tool
	Log     *audit.Log
	Secrets []string // values to keep out of the log, such as the API key
	// SettleAfter is how long after a call was made the API's "nothing
	// here" is believed. Until then the API may still be working on it.
	// Zero means DefaultSettleAfter; negative means at once.
	SettleAfter time.Duration
}

// DefaultSettleAfter leaves a minute after serve's default timeout.
const DefaultSettleAfter = 90 * time.Second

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
	var out []Settled
	for _, intent := range pending {
		rec := r.Lookup(ctx, intent)
		if _, err := r.Log.Append(rec, true); err != nil {
			return out, err
		}
		out = append(out, Settled{Intent: intent, Result: rec.Result, Detail: rec.Error})
	}
	return out, nil
}

// Lookup asks the API about one call. It returns the recovered record,
// which the caller writes to the log.
func (r *Recoverer) Lookup(ctx context.Context, intent audit.Record) *audit.Record {
	rec := &audit.Record{Type: audit.TypeRecovered, CallID: intent.CallID, IntentSeq: intent.Seq, Tool: intent.Tool}
	r.settle(ctx, intent, rec)
	return rec
}

// settle fills in rec for one call.
func (r *Recoverer) settle(ctx context.Context, intent audit.Record, rec *audit.Record) {
	unknown := func(format string, a ...any) {
		rec.Result, rec.Error = audit.ResultUnknown, fmt.Sprintf(format, a...)
	}
	if intent.Request == nil {
		rec.Result, rec.Error = audit.ResultNotApplied, "no request was built for this call, so nothing was sent"
		return
	}
	t := tools.Find(r.Tools, intent.Tool, intent.Request.Method, intent.Request.URL)
	switch {
	case t == nil:
		unknown("%s is not a tool in this spec", intent.Tool)
		return
	case t.ReadOnly():
		rec.Result, rec.Error = audit.ResultNotApplied, "a read-only call changes nothing"
		return
	case intent.Request.IdempotencyKey == "":
		unknown("the call had no Idempotency-Key to look it up by")
		return
	case strings.Contains(intent.Request.IdempotencyKey, audit.Marker):
		unknown("the Idempotency-Key was redacted in the log, so it can't be looked up")
		return
	case t.Lookup == "":
		unknown("the spec names no lookup for %s (x-writgate-lookup)", t.Name())
		return
	}
	// tools.Build checked that it exists.
	lookup := r.Tools[slices.IndexFunc(r.Tools, func(l *tools.Tool) bool { return l.Name() == t.Lookup })]
	key := intent.Request.IdempotencyKey

	q, problem := plan(t, lookup, intent.Arguments)
	if problem != "" {
		unknown("%s", problem)
		return
	}
	red := audit.NewRedactor(merge(t.Sensitive, lookup.Sensitive), r.Secrets...)
	ask := func(args map[string]json.RawMessage) {
		args = maps.Clone(args)
		args[tools.LookupKeyArg], _ = json.Marshal(key)
		raw, _ := json.Marshal(args)
		p, invalid := r.Client.Prepare(lookup, raw)
		if invalid != nil {
			unknown("the lookup %s could not be built from the call's arguments", lookup.Name())
			return
		}
		rec.Request = &audit.Request{Method: p.Method, URL: red.Text("request.url", p.SafeURL)}
		rec.Response = nil
		resp, err := r.Client.Send(ctx, p)
		if err != nil {
			unknown("the lookup got no response: %s", red.Text("error", strings.ReplaceAll(err.Error(), p.URL, p.SafeURL)))
			return
		}
		var id string
		rec.Result, rec.Error, id = found(resp, key, t, q.sent)
		rec.Response = red.Response(resp.Status, resp.Body, resp.Truncated)
		if id != "" { // after the response, which shows what is sensitive
			if t.Sensitive["id"] || lookup.Sensitive["id"] {
				id = audit.Marker
			}
			rec.Error = strings.Replace(rec.Error, idPlace, audit.Shorten(red.Text("error", id), audit.MaxName), 1)
		}
	}
	ask(q.args)
	for _, args := range q.more {
		if rec.Result != audit.ResultNotApplied {
			break
		}
		ask(args)
	}
	if rec.Result == audit.ResultNotApplied {
		if wait := r.wait(intent); wait > 0 {
			unknown("the API has nothing for this Idempotency-Key yet, but the call is recent: ask again in %s", wait.Round(time.Second))
		} else if q.doubt != "" {
			unknown("the lookup returned an empty list, but may have looked in the wrong place: %s", q.doubt)
		}
	}
	rec.Redacted = red.TakePaths()
}

// query is how to ask the lookup about a call.
type query struct {
	sent map[string]json.RawMessage // the call's arguments
	args map[string]json.RawMessage // what the lookup needs, and every header
	// more are args with the optional arguments the two tools share, in
	// every combination. One can say where to look, such as an account, but
	// also be a filter on something that has changed since, such as a
	// status. So the lookup is asked without them and, while that finds
	// nothing, with them.
	more []map[string]json.RawMessage
	// doubt is why finding nothing proves nothing, or "".
	doubt string
}

// plan works out what to ask the lookup, or why it can't be asked.
func plan(t, lookup *tools.Tool, arguments json.RawMessage) (q query, problem string) {
	_ = json.Unmarshal(arguments, &q.sent)
	q.args = map[string]json.RawMessage{}
	var optional []string
	passed := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(lookup.Args)) {
		from := name
		if lookup.Args[name].In == tools.InHeader {
			for other, arg := range t.Args { // X-Account and x-account are one
				if arg.In == tools.InHeader && strings.EqualFold(other, name) {
					from = other
				}
			}
		}
		v, shared := q.sent[from]
		if !shared || name == tools.LookupKeyArg || string(v) == "null" {
			continue
		}
		passed[from] = true
		hidden := ""
		if bytes.Contains(v, []byte(audit.Marker)) {
			hidden = "was redacted in the log"
		} else if audit.IsCut(v) {
			hidden = "was too long for the log"
		}
		switch {
		case hidden != "" && lookup.Requires(name):
			return q, fmt.Sprintf("the lookup needs %s, which %s", name, hidden)
		case hidden != "":
			q.doubt = fmt.Sprintf("it wasn't given %s, which %s", name, hidden)
		case lookup.Requires(name) || lookup.Args[name].In == tools.InHeader:
			q.args[name] = v
		default:
			optional = append(optional, name)
		}
	}
	if len(optional) > maxOptional {
		q.doubt = "it shares too many optional arguments with the call to try each: " + strings.Join(optional, ", ")
	} else {
		for set := 1; set < 1<<len(optional); set++ {
			args := maps.Clone(q.args)
			for i, name := range optional {
				if set&(1<<i) != 0 {
					args[name] = q.sent[name]
				}
			}
			q.more = append(q.more, args)
		}
	}
	// "account" in the call can be "account_id" in the lookup.
	for name := range lookup.Args {
		if _, given := q.sent[name]; given || name == tools.LookupKeyArg {
			continue
		}
		for _, other := range slices.Sorted(maps.Keys(q.sent)) {
			a, b := plainName(name), plainName(other)
			if !passed[other] && string(q.sent[other]) != "null" && (a == b+"id" || b == a+"id") {
				q.doubt = fmt.Sprintf("it takes %s, which may be the %s of the call", name, other)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(q.sent)) {
		if t.Args[name].In == tools.InHeader && !passed[name] && string(q.sent[name]) != "null" && !tools.IsKeyName(name) && !aboutRequest.MatchString(name) {
			q.doubt = fmt.Sprintf("it doesn't take %s, which the call was made with", name)
		}
	}
	return q, ""
}

// maxOptional is the most optional arguments tried in every combination.
const maxOptional = 3

// aboutRequest are headers that say something about one request, not about
// what it acts on.
var aboutRequest = regexp.MustCompile(`(?i)request-?id|correlation|trace|^accept|^content-|^user-agent$|^if-|^prefer$`)

// Settled reports whether a call is old enough for the API to be done with
// it.
func (r *Recoverer) Settled(intent audit.Record) bool { return r.wait(intent) <= 0 }

// Age is how long ago a call was made. One with no readable time is taken
// to be very old.
func Age(intent audit.Record) time.Duration {
	made, err := time.Parse(time.RFC3339, intent.Time)
	if err != nil {
		return 1<<63 - 1
	}
	return time.Since(made)
}

// wait is how much longer the API could still be working on a call.
func (r *Recoverer) wait(intent audit.Record) time.Duration {
	after := r.SettleAfter
	if after == 0 {
		after = DefaultSettleAfter
	}
	made, err := time.Parse(time.RFC3339, intent.Time)
	if after < 0 || err != nil {
		return 0
	}
	// A clock set back since must not make the wait longer than after.
	return min(after-time.Since(made), after)
}

// found reads a lookup response. The call was applied only if a returned
// object carries the same idempotency key: an API that ignored the search
// parameter and returned everything must not count as a match. A 404 says
// nothing about the call: a wrong base URL gives one too.
//
// Nor does an object count that shows another amount or target than the
// call's: it may be the result of something else the key was used for.
//
// The detail holds idPlace where the id belongs.
func found(resp *upstream.Response, key string, t *tools.Tool, sent map[string]json.RawMessage) (result, detail, id string) {
	if resp.Status < 200 || resp.Status > 299 {
		return audit.ResultUnknown, fmt.Sprintf("the lookup returned HTTP %d", resp.Status), ""
	}
	if resp.Status != http.StatusOK {
		return audit.ResultUnknown, fmt.Sprintf("the lookup returned HTTP %d, which may not be the whole answer", resp.Status), ""
	}
	if resp.Truncated {
		return audit.ResultUnknown, "the lookup's response was too large to read", ""
	}
	var items []json.RawMessage
	var page map[string]any
	if json.Unmarshal(resp.Body, &items) != nil || items == nil {
		var p struct {
			Data *[]json.RawMessage `json:"data"`
		}
		if json.Unmarshal(resp.Body, &p) != nil || p.Data == nil || json.Unmarshal(resp.Body, &page) != nil {
			return audit.ResultUnknown, `the lookup's response is not a list, or an object with a "data" list`, ""
		}
		items = *p.Data
		delete(page, "data")
	}
	for _, item := range items {
		var obj struct {
			ID     json.RawMessage `json:"id"`
			Key    *string         `json:"idempotency_key"`
			Status any             `json:"status"`
		}
		if json.Unmarshal(item, &obj) == nil && obj.Key != nil && *obj.Key == key {
			if name := differs(item, t, sent); name != "" {
				return audit.ResultUnknown, fmt.Sprintf("the API has a result for this Idempotency-Key, but it shows another %s than the call, so it may be from a different call: check it", name), ""
			}
			// The status matters: the API keeps a declined payment too.
			status := ""
			if s, ok := obj.Status.(string); ok && plainWord.MatchString(s) {
				status = ", with status " + s
			}
			if id := bytes.Trim(obj.ID, `"`); len(id) > 0 && string(id) != "null" {
				return audit.ResultApplied, "the API has " + idPlace + " for this Idempotency-Key" + status, string(id)
			}
			return audit.ResultApplied, "the API has a result for this Idempotency-Key" + status, ""
		}
	}
	if len(items) > 0 {
		return audit.ResultUnknown, "the lookup returned results, but none shows this Idempotency-Key", ""
	}
	if slices.ContainsFunc(resp.Header.Values("Link"), nextLink.MatchString) {
		return audit.ResultUnknown, "the lookup returned an empty list, but its Link header names a next page", ""
	}
	if name := doubtfulHeader(resp.Header); name != "" {
		return audit.ResultUnknown, fmt.Sprintf("the lookup returned an empty list, but its %s header says that may not be all", name), ""
	}
	if name := incomplete(page); name != "" {
		return audit.ResultUnknown, fmt.Sprintf("the lookup returned an empty list, but its %q says that may not be all", name), ""
	}
	return audit.ResultNotApplied, "the API has nothing for this Idempotency-Key", ""
}

const idPlace = "\x00id\x00"

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_ -]{1,40}$`)

var nextLink = regexp.MustCompile(`(?i)rel\s*=\s*"?[^",;]*\bnext\b`)

// doubtfulHeader returns the name of a header that could say that an empty
// list isn't the whole answer, or "".
func doubtfulHeader(h http.Header) string {
	for _, name := range slices.Sorted(maps.Keys(h)) {
		value := strings.ToLower(strings.TrimSpace(h.Get(name)))
		n, err := strconv.ParseFloat(value, 64)
		nothing := value == "" || value == "false" || value == "null" || value == "none" || err == nil && n == 0
		plain := plainName(name)
		switch {
		case plain == "contentrange":
			if !strings.HasSuffix(value, "/0") {
				return name
			}
		case nothing || strings.Contains(plain, "ratelimit") || strings.HasSuffix(plain, "account"):
		case strings.Contains(plain, "pages") && err == nil && n <= 1:
		case unfinished.MatchString(plain):
			return name
		}
	}
	return ""
}

var unfinished = regexp.MustCompile(`warning|total|count$|next(page|cursor|token|link|offset|marker)?$|more|truncated|partial|incomplete|error`)

// differs returns the name of a field that both the call and the object the
// API returned show, with different values: any number, or text that says
// what the call acts on. Other text, such as a status, can have changed.
func differs(item json.RawMessage, t *tools.Tool, sent map[string]json.RawMessage) string {
	args := map[string]any{}
	for name, raw := range sent {
		// The target's own "id" is not the id of what the call made, and an
		// unqualified name in the path is the target's too.
		plain := plainName(name)
		if t.Args[name].In == tools.InPath && (plain == "uuid" || plain == "guid" || !strings.HasSuffix(plain, "id")) || plain == "id" {
			continue
		}
		args[name] = decode(raw)
	}
	if body, ok := args["body"].(map[string]any); ok && t.Args["body"].In == tools.InBody {
		delete(args, "body")
		maps.Copy(args, body)
	}
	obj, _ := decode(item).(map[string]any)
	return differIn(args, obj, func(name string) bool {
		return slices.Contains(t.Identity, name) || slices.Contains(t.Identity, "body."+name)
	})
}

func differIn(args, obj map[string]any, target func(string) bool) string {
	for _, name := range slices.Sorted(maps.Keys(args)) {
		a, b := args[name], obj[name]
		if inner, ok := a.(map[string]any); ok {
			got, _ := b.(map[string]any)
			if bad := differIn(inner, got, func(field string) bool { return target(name + "." + field) }); bad != "" {
				return name + "." + bad
			}
			continue
		}
		x, isNumber := numeric(a)
		if y, ok := numeric(b); ok && isNumber {
			if _, text := a.(string); decimal.Canonical(x) != decimal.Canonical(y) && (!text || target(name)) {
				return name
			}
			continue
		}
		c, ok1 := a.(string)
		d, ok2 := b.(string)
		if ok1 && ok2 && d != "" && target(name) && !audit.Hidden(c) && !sameText(c, d) {
			return name
		}
	}
	return ""
}

func decode(raw json.RawMessage) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	_ = dec.Decode(&v)
	return v
}

var number = regexp.MustCompile(`^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?$`)

// numeric returns a number, or text that holds one, as it is written.
func numeric(v any) (string, bool) {
	switch t := v.(type) {
	case json.Number:
		return t.String(), true
	case string:
		s := strings.TrimSpace(t)
		return s, number.MatchString(s)
	}
	return "", false
}

// sameText compares text the way an API may rewrite it: capitals, spaces
// and dashes don't count, and a date can have got a time.
func sameText(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if date.MatchString(a) && strings.HasPrefix(b, a) || date.MatchString(b) && strings.HasPrefix(a, b) {
		return true
	}
	t, ok1 := when(a)
	u, ok2 := when(b)
	if ok1 && ok2 {
		return t.Equal(u)
	}
	return letters(a) == letters(b)
}

// when reads a time. One without a zone is taken to be in UTC.
func when(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

var date = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

func letters(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

// harmless says for each field that may stand beside an empty list which
// values leave the list believable. Names are compared in lower case,
// without "_" and "-". Any other field could say that something is missing
// or went wrong, in words nobody thought of, so it makes the result
// unknown, unless it is empty.
var harmless = map[string]func(any) bool{
	"hasmore": isFalse, "more": isFalse, "truncated": isFalse, "partial": isFalse, "incomplete": isFalse, "hasnext": isFalse, "hasnextpage": isFalse, "timedout": isFalse, "error": isFalse,
	"success": isTrue, "ok": isTrue, "complete": isTrue,
	"status": isFine, "code": isFine,
	"page": atMostOne, "pages": atMostOne, "totalpages": atMostOne, "pagecount": atMostOne, "currentpage": atMostOne, "lastpage": atMostOne,
	"limit": isNumber, "perpage": isNumber, "pagesize": isNumber, "size": isNumber, "maxcount": isNumber, "maxresults": isNumber, "took": isNumber, "duration": isNumber,
	"object": isList, "type": isList, "kind": isList, "url": isText, "path": isText, "self": isFirstPage, "first": isText, "last": isFirstPage, "requestid": isText, "traceid": isText, "version": anything, "apiversion": anything, "timestamp": anything,
	"generatedat": isTime, "retrievedat": isTime, "createdat": isTime, "updatedat": isTime, "servertime": isTime, "time": isTime, "date": isTime, "now": isTime, "asof": isTime,
	"hasprevious": anything, "hasprev": anything, "haspreviouspage": anything,
}

func isFalse(v any) bool  { return v == false }
func isTrue(v any) bool   { return v == true }
func isNumber(v any) bool { _, ok := v.(float64); return ok }
func isText(v any) bool   { _, ok := v.(string); return ok }
func anything(any) bool   { return true }
func isTime(v any) bool   { s, ok := v.(string); return isNumber(v) || ok && aTime.MatchString(s) }
func isList(v any) bool {
	s, ok := v.(string)
	return ok && aList.MatchString(s) && !strings.Contains(strings.ToLower(s), "error")
}
func atMostOne(v any) bool { n, ok := v.(float64); return ok && n <= 1 }
func isFine(v any) bool {
	s := strings.ToLower(fmt.Sprint(v))
	return s == "ok" || s == "success" || s == "200" || s == "true"
}

var (
	aTime = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}([T ][0-9:.,]+ ?([Zz]|[+-][0-9:]+)?)?$`)
	// aList is what an object that is a list calls itself.
	aList     = regexp.MustCompile(`(?i)^[a-z0-9_.-]*(list|page|collection|array|results?)$`)
	otherPage = regexp.MustCompile(`(?i)[?&]([a-z_%\[\]0-9-]*page[a-z_%\[\]0-9-]*|[a-z_%\[\]-]*(offset|cursor|after|before)[a-z_%\[\]-]*|skip|start|token)=([^&]*)`)
)

// isFirstPage reports whether a link doesn't point at a later page.
func isFirstPage(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	for _, m := range otherPage.FindAllStringSubmatch(s, -1) {
		name := strings.ToLower(m[1])
		if strings.Contains(name, "size") || strings.Contains(name, "per") {
			continue
		}
		if m[3] != "" && m[3] != "0" && m[3] != "1" {
			return false
		}
	}
	return true
}

// incomplete returns the name of a field beside an empty list that could
// say the list isn't the whole answer, or "".
func incomplete(page map[string]any) string {
	for _, name := range slices.Sorted(maps.Keys(page)) {
		v := page[name]
		if empty(v) {
			continue
		}
		if inner, ok := v.(map[string]any); ok { // "meta", "pagination"
			if bad := incomplete(inner); bad != "" {
				return bad
			}
			continue
		}
		if check := harmless[plainName(name)]; check == nil || !check(v) {
			return name
		}
	}
	return ""
}

func plainName(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
}

// empty reports whether a JSON value says nothing: null, zero, "", [] or
// {}. False isn't among them: "success: false" says a lot.
func empty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case float64:
		return t == 0
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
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
