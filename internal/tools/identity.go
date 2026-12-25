package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"

	"github.com/mattchris3/writgate/internal/decimal"
)

// extIdentity lists the arguments that say what a write acts on.
const extIdentity = "x-writgate-identity"

// IsKeyName reports whether a parameter or field with this name carries an
// Idempotency-Key, however it is spelled: Idempotency-Key,
// idempotency_key, X-Idempotency-Key, idempotencyKey.
func IsKeyName(name string) bool {
	name = strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(name))
	return strings.TrimPrefix(name, "x") == "idempotencykey"
}

// Key returns the Idempotency-Key in a write's arguments, and whether its
// value is sensitive. A read has none.
func (t *Tool) Key(args map[string]any) (key string, sensitive bool) {
	if t.ReadOnly() {
		return "", false
	}
	find := func(fields map[string]any) bool {
		names := make([]string, 0, 1)
		for name := range fields {
			if IsKeyName(name) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			if s, ok := fields[name].(string); ok && s != "" {
				key, sensitive = s, t.Sensitive[name]
				return true
			}
		}
		return false
	}
	if !find(args) && t.Args["body"].In == InBody {
		if body, ok := args["body"].(map[string]any); ok {
			find(body)
		}
	}
	return key, sensitive
}

// An Action says what a call does, however it is worded and whatever key it
// carries: the value of each argument in Identity. The others are left out,
// because an agent that tries again often changes them (a reason added, the
// full amount spelled out). For the same reason numbers are compared by
// value, also in text, and an argument that is null or has its default
// value is the same as one left out.
type Action map[string]string

// String writes the action down; equal ones read the same.
func (a Action) String() string {
	b, _ := json.Marshal(a) // keys sorted
	return string(b)
}

// MayBe reports whether two calls can be the same action as far as both
// show it: a value only one of them has, or one that is hidden, tells
// nothing.
func (a Action) MayBe(b Action, hidden func(string) bool) bool {
	for name, v := range a {
		if w, ok := b[name]; ok && v != w && !hidden(v) && !hidden(w) {
			return false
		}
	}
	return true
}

// Action returns what a call with these arguments does.
func (t *Tool) Action(args []byte) Action {
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return Action{"": string(args)}
	}
	schema, _ := t.Def.InputSchema.(map[string]any)
	drop := func(fields map[string]any) {
		for name := range fields {
			if IsKeyName(name) {
				delete(fields, name)
			}
		}
	}
	drop(m)
	if body, ok := m["body"].(map[string]any); ok && t.Args["body"].In == InBody {
		drop(body)
	}
	out := Action{}
	add := func(name string, v any) {
		if v != nil {
			b, _ := json.Marshal(v)
			out[name] = string(b)
		}
	}
	if len(t.identity) == 0 {
		for name, v := range m {
			add(name, canonical(v, property(schema, name)))
		}
	}
	for i, path := range t.identity {
		add(t.Identity[i], pick(m, schema, path))
	}
	return out
}

// pick returns the value at a path, rewritten by canonical. Below a list it
// is the list of that value in every item.
func pick(v any, schema map[string]any, path []string) any {
	if len(path) == 0 {
		return canonical(v, schema)
	}
	if list, ok := v.([]any); ok {
		out := make([]any, len(list))
		for i := range list {
			out[i] = pick(list[i], items(schema), path)
		}
		return out
	}
	obj, _ := v.(map[string]any)
	if obj == nil {
		return nil
	}
	return pick(obj[path[0]], property(schema, path[0]), path[1:])
}

// Find returns the tool a call in the log was made with. A tool can have
// got another name since, so the request counts too: its method and URL.
func Find(ts []*Tool, name, method, url string) *Tool {
	var byURL *Tool
	for _, t := range ts {
		if t.Method != method || !t.fits(url) {
			continue
		}
		if t.Name() == name {
			return t
		}
		// "/refunds" fits the end of "/charges/{id}/refunds" too, so the
		// longest wins, and then the one with the fewest placeholders.
		if byURL == nil || slices.Compare([]int{strings.Count(t.Path, "/"), -strings.Count(t.Path, "{")},
			[]int{strings.Count(byURL.Path, "/"), -strings.Count(byURL.Path, "{")}) > 0 {
			byURL = t
		}
	}
	if byURL != nil {
		return byURL
	}
	for _, t := range ts {
		if t.Name() == name {
			return t
		}
	}
	return nil
}

var placeholder = regexp.MustCompile(`\\\{[^/{}]*\\\}`)

// fits reports whether a URL, on any host, is one of the tool's.
func (t *Tool) fits(url string) bool {
	path := placeholder.ReplaceAllString(regexp.QuoteMeta(t.Path), `[^/?]+`)
	ok, err := regexp.MatchString(`^[^?]*`+path+`(\?|$)`, url)
	return err == nil && ok
}

// canonical rewrites a value so that equal ones read the same. It returns
// nil for one that says no more than leaving it out: null, the default, or
// an object with nothing else in it.
func canonical(v any, schema map[string]any) any {
	out := plain(v, schema)
	if m, ok := out.(map[string]any); ok && len(m) == 0 {
		return nil
	}
	if d, ok := schema["default"]; ok && out != nil {
		raw, _ := json.Marshal(d)
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var def any
		if dec.Decode(&def) == nil && reflect.DeepEqual(out, plain(def, schema)) {
			return nil
		}
	}
	return out
}

func plain(v any, schema map[string]any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for name, field := range t {
			if field = canonical(field, property(schema, name)); field != nil {
				out[name] = field
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = plain(t[i], items(schema))
		}
		return out
	case json.Number:
		return "number " + decimal.Canonical(t.String())
	case string:
		if s := strings.TrimSpace(t); textNumber.MatchString(s) {
			return "number " + decimal.Canonical(s)
		}
		return "text " + t
	}
	return v
}

// textNumber is text that is an amount rather than an id: "0012" and "12"
// can be two accounts.
var textNumber = regexp.MustCompile(`^[+-]?([0-9]+\.[0-9]*|\.[0-9]+|0|[1-9][0-9]*)([eE][+-]?[0-9]+)?$`)

// Unprotected says why the guard against repeating a write can't fully
// protect this tool, or "" when it can.
func (t *Tool) Unprotected() string {
	if t.ReadOnly() || t.Idempotent() {
		return ""
	}
	var why []string
	switch {
	case !t.takesKey:
		why = append(why, "it takes no Idempotency-Key, so a call with an unknown result can't be looked up, and blocks the same action until a person records what happened (writgate audit settle); if an argument is such a key under another name, a retry with a new one counts as a new call unless "+extIdentity+" names the arguments that count")
	case t.Lookup == "":
		why = append(why, "the spec names no lookup ("+extLookup+"), so only a person can settle a call with an unknown result (writgate audit settle)")
	}
	if len(t.Identity) == 0 || t.loose {
		why = append(why, "the spec doesn't require the arguments that say what it acts on, so a retry worded differently counts as a new call; name them in "+extIdentity)
	}
	return strings.Join(why, "; ")
}

// Shape changes whenever the way calls are compared can have changed: with
// anything in the tool's input schema or identity.
func (t *Tool) Shape() string { return t.shape }

// identify works out which arguments say what a write acts on: the ones the
// operation names in x-writgate-identity, or else every required one. For
// an object that has required fields of its own, those stand for it, and
// for a list of such objects as well.
func (t *Tool) identify(op *v3.Operation, input map[string]any, required []string, body map[string]any) error {
	nested := t.Args["body"].In == InBody
	for name := range t.Args {
		t.takesKey = t.takesKey || IsKeyName(name)
	}
	if nested {
		for name := range fieldNames(body) {
			t.takesKey = t.takesKey || IsKeyName(name)
		}
	}
	add := func(path ...string) {
		if name := strings.Join(path, "."); !slices.Contains(t.Identity, name) {
			t.Identity = append(t.Identity, name)
			t.identity = append(t.identity, path)
		}
	}

	var walk func(schema map[string]any, names []string, prefix []string)
	reach := func(field map[string]any, path []string) {
		inner := requiredFields(field)
		if len(inner) > 0 && len(path) < maxDepth {
			walk(field, inner, path)
			return
		}
		t.loose = t.loose || len(fieldNames(field)) > 0 || object(field)["$ref"] != nil
		add(path...)
	}
	walk = func(schema map[string]any, names []string, prefix []string) {
		for _, name := range names {
			inBody := len(prefix) == 1 && prefix[0] == "body" && nested
			if IsKeyName(name) && (len(prefix) == 0 || inBody) {
				continue
			}
			reach(property(schema, name), append(slices.Clone(prefix), name))
		}
	}

	if n := extension(op, extIdentity); n != nil {
		var names []string
		if err := n.Decode(&names); err != nil || len(names) == 0 {
			return fmt.Errorf("%s must be a list of argument names", extIdentity)
		}
		for _, name := range names {
			path := findPath(input, name)
			if path == nil && nested {
				if inner := findPath(body, name); inner != nil {
					path = append([]string{"body"}, inner...)
				}
			}
			if path == nil {
				return fmt.Errorf("%s names %q, which is not an argument", extIdentity, name)
			}
			if IsKeyName(path[len(path)-1]) {
				return fmt.Errorf("%s names %q, but the key is what differs between two tries at one action", extIdentity, name)
			}
			field := input
			for _, name := range path {
				field = property(field, name)
			}
			reach(field, path)
		}
		return nil
	}

	// A body the spec forgot to mark required still says it by its fields.
	top := slices.Clone(required)
	if nested {
		if len(requiredFields(body)) > 0 && !slices.Contains(top, "body") {
			top = append(top, "body")
		}
	} else {
		top = append(top, requiredFields(body)...)
	}
	walk(input, top, nil)
	return nil
}

// maxDepth is how far into nested objects the identity goes.
const maxDepth = 8

// findPath finds an argument, or a field inside one, by its dotted name.
func findPath(schema map[string]any, name string) []string {
	fields := fieldNames(schema)
	if fields[name] {
		return []string{name}
	}
	for i := range len(name) {
		if name[i] == '.' && fields[name[:i]] {
			if inner := findPath(property(schema, name[:i]), name[i+1:]); inner != nil {
				return append([]string{name[:i]}, inner...)
			}
		}
	}
	return nil
}

// combined are the ways one schema is made of others.
var combined = []string{"allOf", "anyOf", "oneOf"}

func parts(schema map[string]any, how string) []map[string]any {
	list, _ := schema[how].([]any)
	var out []map[string]any
	for _, p := range list {
		if s, ok := p.(map[string]any); ok {
			out = append(out, s)
		}
	}
	return out
}

// items returns the schema of a list's items, or nil when it is no list.
func items(schema map[string]any) map[string]any {
	if s, ok := schema["items"].(map[string]any); ok {
		return s
	}
	for _, p := range parts(schema, "allOf") {
		if s := items(p); s != nil {
			return s
		}
	}
	return nil
}

// object returns the schema of the objects in a list, however deep, and any
// other schema as it is.
func object(schema map[string]any) map[string]any {
	for {
		s := items(schema)
		if s == nil {
			return schema
		}
		schema = s
	}
}

// fieldNames returns the names of an object schema's fields, from the
// schemas it combines too. For a list they are those of its items, as in
// property and requiredFields.
func fieldNames(schema map[string]any) map[string]bool {
	schema = object(schema)
	out := map[string]bool{}
	props, _ := schema["properties"].(map[string]any)
	for name := range props {
		out[name] = true
	}
	for _, how := range combined {
		for _, p := range parts(schema, how) {
			for name := range fieldNames(p) {
				out[name] = true
			}
		}
	}
	return out
}

// property returns the schema of a field, or nil.
func property(schema map[string]any, name string) map[string]any {
	schema = object(schema)
	props, _ := schema["properties"].(map[string]any)
	if p, ok := props[name].(map[string]any); ok {
		return p
	}
	for _, how := range combined {
		for _, part := range parts(schema, how) {
			if p := property(part, name); p != nil {
				return p
			}
		}
	}
	return nil
}

// requiredFields returns the fields an object schema requires, sorted: its
// own, those of every schema in allOf, and those that all the alternatives
// of an anyOf or oneOf require.
func requiredFields(schema map[string]any) []string {
	schema = object(schema)
	found := map[string]bool{}
	list, _ := schema["required"].([]any)
	for _, r := range list {
		if s, ok := r.(string); ok {
			found[s] = true
		}
	}
	for _, p := range parts(schema, "allOf") {
		for _, name := range requiredFields(p) {
			found[name] = true
		}
	}
	for _, how := range []string{"anyOf", "oneOf"} {
		alternatives := parts(schema, how)
		count := map[string]int{}
		for _, p := range alternatives {
			for _, name := range requiredFields(p) {
				count[name]++
			}
		}
		for name, n := range count {
			if n == len(alternatives) {
				found[name] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// Requires reports whether the tool can't be called without an argument.
func (t *Tool) Requires(name string) bool {
	schema, _ := t.Def.InputSchema.(map[string]any)
	required, _ := schema["required"].([]string)
	return slices.Contains(required, name)
}
