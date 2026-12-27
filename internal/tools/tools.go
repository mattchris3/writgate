// Package tools turns the operations of an OpenAPI document into MCP tool
// definitions: one operation becomes one tool. It records, for each tool
// argument, where it goes in the HTTP request, so a handler can rebuild the
// call later. The rules are in docs/SPEC.md, section 3.
package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pb33f/go-yaml"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"
	"github.com/pb33f/libopenapi/orderedmap"
)

// Location says where a tool argument goes in the HTTP request.
type Location string

// Argument locations.
const (
	InPath      Location = "path"
	InQuery     Location = "query"
	InHeader    Location = "header"
	InBodyField Location = "body-field" // a top-level field of a JSON object body
	InBody      Location = "body"       // the whole JSON body
)

// Arg binds one tool argument to its place in the HTTP request.
type Arg struct {
	In   Location
	Name string // the name in the request: the parameter or body field name
}

// Tool is one operation served as an MCP tool.
type Tool struct {
	Def    *mcp.Tool
	Method string // upper case, e.g. "POST"
	Path   string // the path template, e.g. "/charges/{charge_id}"
	Args   map[string]Arg
	// BodyRequired says the API wants a body, also when no field is given.
	BodyRequired bool
	// Input is the resolved input schema, used to validate arguments before
	// any request is sent.
	Input *jsonschema.Resolved
	// Identity names the arguments that say what a call acts on, so that a
	// second attempt is known for the same action: the required ones, or
	// those the operation lists in "x-writgate-identity". A field inside an
	// argument is "body.amount". Empty means all of them.
	Identity []string
	identity [][]string // Identity, name by name
	loose    bool       // an optional field in it can make a retry look new
	shape    string
	takesKey bool // has an Idempotency-Key argument
	// Sensitive holds the names of fields whose values must never be
	// written to the audit log: those marked "format: password" or
	// "x-writgate-sensitive: true" anywhere in the request or a response.
	// The empty name means a whole response body is marked.
	Sensitive map[string]bool
	// Lookup is the read-only tool that finds this call's result by
	// Idempotency-Key when it is unknown, from "x-writgate-lookup". It is
	// called with the arguments the two tools share plus LookupKeyArg.
	// Empty when the operation names none.
	Lookup string
}

const (
	maxNotGiven = 200    // more than a person reads
	maxLooked   = 10_000 // values, so that a strange request costs little time
)

// NotGiven returns the arguments a call leaves out, or gives as null, with
// what the API says about each and the default. A field inside another one is
// "body.amount" or "lines[0].quantity". When there are too many, "..." says
// so; those furthest out come first.
func (t *Tool) NotGiven(args map[string]any) map[string]string {
	out := map[string]string{}
	type part struct {
		schema map[string]any
		v      any
		path   string
	}
	input, _ := t.Def.InputSchema.(map[string]any)
	next := []part{{input, args, ""}}
	for i := 0; i < len(next); i++ {
		if i >= maxLooked || len(out) >= maxNotGiven {
			out["..."] = "The request is too large to list everything that was left out."
			break
		}
		path := next[i].path
		switch v := next[i].v.(type) {
		case []any:
			for j, e := range v {
				if len(next) > maxLooked {
					break
				}
				next = append(next, part{next[i].schema, e, fmt.Sprintf("%s[%d]", path, j)}) // a list has the fields of its items
			}
		case map[string]any:
			if path != "" {
				path += "."
			}
			for _, name := range slices.Sorted(maps.Keys(fieldNames(next[i].schema))) {
				field := property(next[i].schema, name)
				if v[name] != nil {
					next = append(next, part{field, v[name], path + name})
					continue
				}
				about, _ := field["description"].(string)
				if d, ok := field["default"]; ok && d != nil {
					about = strings.TrimSpace(fmt.Sprintf("%s (default: %v)", about, d))
				}
				out[path+name] = about
			}
		}
	}
	return out
}

// LookupKeyArg is the argument of a lookup tool that takes the
// Idempotency-Key to search for.
const LookupKeyArg = "idempotency_key"

// Name is the tool's name.
func (t *Tool) Name() string { return t.Def.Name }

// ReadOnly reports whether the tool is in the policy group "readonly".
func (t *Tool) ReadOnly() bool { return t.Def.Annotations.ReadOnlyHint }

// Idempotent reports whether doing the call twice is the same as doing it
// once, by HTTP's rules: true for PUT and DELETE.
func (t *Tool) Idempotent() bool { return t.Def.Annotations.IdempotentHint }

// Destructive reports whether the tool is in the policy group "destructive".
func (t *Tool) Destructive() bool {
	a := t.Def.Annotations
	return !a.ReadOnlyHint && (a.DestructiveHint == nil || *a.DestructiveHint)
}

// Extension keys writgate reads from an operation.
const (
	extName        = "x-writgate-name"
	extDestructive = "x-writgate-destructive"
	extSensitive   = "x-writgate-sensitive"
	extLookup      = "x-writgate-lookup"
)

var (
	validName   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	nonWord     = regexp.MustCompile(`\W`)
	badChars    = regexp.MustCompile(`[^A-Za-z0-9_-]`)
	underscores = regexp.MustCompile(`__+`)
)

// Build maps every operation in doc to a tool. An operation writgate can't
// serve is skipped with a warning; a conflict that would make tool names
// ambiguous is an error.
func Build(doc *v3.Document) (tools []*Tool, warnings []string, err error) {
	if doc == nil || doc.Paths == nil || doc.Paths.PathItems == nil {
		return nil, nil, nil
	}
	hidden := secretParams(doc)
	seen := map[string]string{}
	for pp := doc.Paths.PathItems.First(); pp != nil; pp = pp.Next() {
		path, item := pp.Key(), pp.Value()
		for op := item.GetOperations().First(); op != nil; op = op.Next() {
			method := strings.ToUpper(op.Key())
			call := method + " " + path
			t, skip, err := build(doc, method, path, item, op.Value(), hidden)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", call, err)
			}
			if skip != "" {
				warnings = append(warnings, fmt.Sprintf("skipped %s: %s", call, skip))
				continue
			}
			if prev, dup := seen[t.Name()]; dup {
				return nil, nil, fmt.Errorf("tool name %q is used by both %s and %s; set %s on one of them", t.Name(), prev, call, extName)
			}
			seen[t.Name()] = call
			for _, code := range markResponses(doc, op.Value(), t.Sensitive) {
				warnings = append(warnings, fmt.Sprintf("%s: the schema of its %s response can't be read, so none of the tool's responses are logged", call, code))
			}
			tools = append(tools, t)
		}
	}
	// A lookup must name a read-only tool that can search by key: a typo
	// here would only show up when a call needs recovering.
	byName := map[string]*Tool{}
	for _, t := range tools {
		byName[t.Name()] = t
	}
	for _, t := range tools {
		if t.Lookup == "" {
			continue
		}
		target, ok := byName[t.Lookup]
		switch {
		case !ok:
			return nil, nil, fmt.Errorf("%s: %s names %q, which is not a tool", t.Name(), extLookup, t.Lookup)
		case !target.ReadOnly():
			return nil, nil, fmt.Errorf("%s: %s names %q, which is not read-only", t.Name(), extLookup, t.Lookup)
		case target.Args[LookupKeyArg].In != InQuery:
			return nil, nil, fmt.Errorf("%s: %s names %q, which has no %q query parameter", t.Name(), extLookup, t.Lookup, LookupKeyArg)
		}
	}
	return tools, warnings, nil
}

// secretParams lists the parameters that carry credentials and so must
// never be exposed to the agent: the Authorization header, and every apiKey
// security scheme's header or query parameter. Keys are "in:name", with
// header names lower-cased.
func secretParams(doc *v3.Document) map[string]bool {
	hidden := map[string]bool{"header:authorization": true}
	if doc.Components == nil || doc.Components.SecuritySchemes == nil {
		return hidden
	}
	for s := doc.Components.SecuritySchemes.First(); s != nil; s = s.Next() {
		sc := s.Value()
		if sc != nil && sc.Type == "apiKey" && (sc.In == "header" || sc.In == "query") {
			hidden[paramKey(sc.In, sc.Name)] = true
		}
	}
	return hidden
}

func paramKey(in, name string) string {
	if in == "header" {
		name = strings.ToLower(name)
	}
	return in + ":" + name
}

// build maps one operation. It returns a non-empty skip reason when the
// operation can't be served.
func build(doc *v3.Document, method, path string, item *v3.PathItem, op *v3.Operation, hidden map[string]bool) (*Tool, string, error) {
	name, err := toolName(op, method, path)
	if err != nil {
		return nil, "", err
	}
	t := &Tool{Method: method, Path: path, Args: map[string]Arg{}, Sensitive: map[string]bool{}}
	props := map[string]any{}
	var bodySchema map[string]any
	var required []string
	in := &inliner{doc: doc}
	// refused tells an operation that can't be served from a broken spec.
	refused := func(err error) (*Tool, string, error) {
		if errors.Is(err, errRef) {
			return nil, err.Error(), nil
		}
		return nil, "", err
	}

	for _, p := range mergeParams(item.Parameters, op.Parameters) {
		if hidden[paramKey(p.In, p.Name)] {
			continue // credentials come from writgate's env, never from the agent
		}
		isRequired := p.In == "path" || (p.Required != nil && *p.Required)
		if p.In == "cookie" {
			if isRequired {
				return nil, fmt.Sprintf("required cookie parameter %q (cookie parameters are not supported)", p.Name), nil
			}
			continue
		}
		if _, clash := props[p.Name]; clash {
			return nil, fmt.Sprintf("two parameters are both named %q", p.Name), nil
		}
		s, err := in.param(p)
		if err != nil {
			return refused(fmt.Errorf("parameter %q: %w", p.Name, err))
		}
		if p.Description != "" {
			s["description"] = p.Description
		}
		if p.Extensions != nil {
			if n, ok := p.Extensions.Get(extSensitive); ok && strings.EqualFold(n.Value, "true") {
				t.Sensitive[p.Name] = true
			}
		}
		props[p.Name] = s
		t.Args[p.Name] = Arg{In: Location(p.In), Name: p.Name}
		if isRequired {
			required = append(required, p.Name)
		}
	}

	if rb := op.RequestBody; rb != nil && rb.Content != nil && rb.Content.Len() > 0 {
		mt := jsonMediaType(rb.Content)
		if mt == nil {
			return nil, "request body has no JSON media type", nil
		}
		body, err := in.schema(mt.Schema)
		if err != nil {
			return refused(fmt.Errorf("request body: %w", err))
		}
		bodySchema = body
		bodyRequired := rb.Required != nil && *rb.Required
		t.BodyRequired = bodyRequired
		fields, isObject := body["properties"].(map[string]any)
		clash := false
		for k := range fields {
			if _, ok := props[k]; ok || k == "body" {
				clash = true
			}
		}
		if isObject && !clash && body["type"] != "array" {
			marked := isSensitive(body, in.defs)
			for k, v := range fields {
				props[k] = v
				t.Args[k] = Arg{In: InBodyField, Name: k}
				if marked {
					t.Sensitive[k] = true
				}
			}
			if bodyRequired {
				if req, ok := body["required"].([]any); ok {
					for _, r := range req {
						if s, ok := r.(string); ok {
							required = append(required, s)
						}
					}
				}
			}
		} else {
			if _, ok := props["body"]; ok {
				return nil, `a parameter is named "body", which clashes with the request body`, nil
			}
			props["body"] = body
			t.Args["body"] = Arg{In: InBody, Name: "body"}
			if bodyRequired {
				required = append(required, "body")
			}
		}
	}

	input := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(in.defs) > 0 {
		input["$defs"] = in.defs
	}
	if len(required) > 0 {
		sort.Strings(required)
		input["required"] = required
	}
	resolved, err := resolve(input)
	if err != nil {
		return nil, "", fmt.Errorf("input schema: %w", err)
	}
	t.Input = resolved
	if err := t.identify(op, input, required, bodySchema); err != nil {
		return nil, "", err
	}

	if n := extension(op, extLookup); n != nil {
		t.Lookup = n.Value
	}
	markSensitive(input, in.defs, t.Sensitive)

	b, _ := json.Marshal([]any{input, t.Identity})
	t.shape = string(b)

	// No OutputSchema: a client may drop an answer that doesn't fit it, and
	// then takes a payment that went through for a failure.
	t.Def = &mcp.Tool{
		Name:        name,
		Description: description(op, method, path),
		InputSchema: input,
		Annotations: annotations(op, method),
	}
	return t, "", nil
}

// mergeParams applies OpenAPI's rule that an operation's parameter overrides
// a path-level one with the same name and location.
func mergeParams(pathLevel, opLevel []*v3.Parameter) []*v3.Parameter {
	out := make([]*v3.Parameter, 0, len(pathLevel)+len(opLevel))
	overridden := map[string]bool{}
	for _, p := range opLevel {
		overridden[paramKey(p.In, p.Name)] = true
	}
	for _, p := range pathLevel {
		if !overridden[paramKey(p.In, p.Name)] {
			out = append(out, p)
		}
	}
	return append(out, opLevel...)
}

func (in *inliner) param(p *v3.Parameter) (map[string]any, error) {
	if p.Schema != nil {
		return in.schema(p.Schema)
	}
	if p.Content != nil {
		if mt := jsonMediaType(p.Content); mt != nil {
			return in.schema(mt.Schema)
		}
	}
	return map[string]any{}, nil
}

// jsonMediaType returns application/json, or else the first +json type.
func jsonMediaType(content *orderedmap.Map[string, *v3.MediaType]) *v3.MediaType {
	if mt, ok := content.Get("application/json"); ok {
		return mt
	}
	for c := content.First(); c != nil; c = c.Next() {
		if isJSON(c.Key()) {
			return c.Value()
		}
	}
	return nil
}

func isJSON(mediaType string) bool {
	base, _, _ := strings.Cut(mediaType, ";")
	base = strings.TrimSpace(base)
	return base == "application/json" || strings.HasSuffix(base, "+json")
}

// markResponses marks the sensitive fields of every response, errors
// included. When a schema can't be read, the whole of every response counts
// as marked, and its status code is returned.
func markResponses(doc *v3.Document, op *v3.Operation, out map[string]bool) (unreadable []string) {
	if op.Responses == nil {
		return nil
	}
	mark := func(code string, r *v3.Response) {
		if r == nil || r.Content == nil {
			return
		}
		for c := r.Content.First(); c != nil; c = c.Next() {
			// Of any type: Spring writes JSON down as "*/*".
			if c.Value() == nil || c.Value().Schema == nil {
				continue
			}
			in := &inliner{doc: doc}
			schema, err := in.schema(c.Value().Schema)
			if err != nil {
				out[""] = true
				unreadable = append(unreadable, code)
				continue
			}
			if isSensitive(schema, in.defs) {
				out[""] = true
			}
			markSensitive(schema, in.defs, out)
			markSensitive(in.defs, in.defs, out)
		}
	}
	if op.Responses.Codes != nil {
		for r := op.Responses.Codes.First(); r != nil; r = r.Next() {
			mark(r.Key(), r.Value())
		}
	}
	mark("default", op.Responses.Default)
	return unreadable
}

// toolName: x-writgate-name, else the operationId (FastAPI's
// _<path>_<method> suffix stripped), else <method>_<path>.
func toolName(op *v3.Operation, method, path string) (string, error) {
	if n := extension(op, extName); n != nil {
		if !validName.MatchString(n.Value) {
			return "", fmt.Errorf("%s %q must be 1-64 characters from [A-Za-z0-9_-]", extName, n.Value)
		}
		return n.Value, nil
	}
	lower := strings.ToLower(method)
	name := op.OperationId
	if name != "" {
		// FastAPI's default id is <function name> + re.sub(r"\W", "_", path) + "_" + method.
		suffix := nonWord.ReplaceAllString(path, "_") + "_" + lower
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			name = strings.TrimSuffix(name, suffix)
		}
	} else {
		name = lower + "_" + strings.Trim(nonWord.ReplaceAllString(path, "_"), "_")
		name = underscores.ReplaceAllString(name, "_")
	}
	name = badChars.ReplaceAllString(name, "_")
	if len(name) > 64 {
		name = name[:64]
	}
	return name, nil
}

// description: the summary, then the description, then the call.
func description(op *v3.Operation, method, path string) string {
	var parts []string
	if s := strings.TrimSpace(op.Summary); s != "" {
		if !strings.HasSuffix(s, ".") {
			s += "."
		}
		parts = append(parts, s)
	}
	if d := strings.TrimSpace(op.Description); d != "" {
		parts = append(parts, d)
	}
	parts = append(parts, fmt.Sprintf("(%s %s)", method, path))
	return strings.Join(parts, " ")
}

// annotations: GET/HEAD are read-only; PUT/DELETE are idempotent; every
// write is destructive unless the operation sets x-writgate-destructive: false.
func annotations(op *v3.Operation, method string) *mcp.ToolAnnotations {
	a := &mcp.ToolAnnotations{Title: op.Summary}
	switch method {
	case "GET", "HEAD":
		a.ReadOnlyHint = true
		return a
	case "PUT", "DELETE":
		a.IdempotentHint = true
	}
	destructive := true
	if n := extension(op, extDestructive); n != nil && strings.EqualFold(n.Value, "false") {
		destructive = false
	}
	a.DestructiveHint = &destructive
	return a
}

// isSensitive reports whether the value a schema describes is marked
// "format: password" or "x-writgate-sensitive: true": on the schema itself,
// on one of the schemas it combines, or on the items or values it holds.
// Named properties inside it are left to markSensitive.
func isSensitive(schema any, defs map[string]any) bool {
	seen := map[string]bool{}
	var check func(any) bool
	check = func(schema any) bool {
		s, ok := schema.(map[string]any)
		if !ok {
			return false
		}
		if isMarked(s) {
			return true
		}
		if ref, ok := s["$ref"].(string); ok && !seen[ref] {
			seen[ref] = true
			if check(defs[strings.TrimPrefix(ref, "#/$defs/")]) {
				return true
			}
		}
		for _, k := range []string{"items", "additionalProperties", "unevaluatedProperties", "unevaluatedItems", "contains", "if", "then", "else"} {
			if check(s[k]) {
				return true
			}
		}
		for _, k := range []string{"allOf", "anyOf", "oneOf", "prefixItems"} {
			list, _ := s[k].([]any)
			if slices.ContainsFunc(list, check) {
				return true
			}
		}
		if m, ok := s["patternProperties"].(map[string]any); ok {
			for _, v := range m {
				if check(v) {
					return true
				}
			}
		}
		return false
	}
	return check(schema)
}

func isMarked(schema map[string]any) bool {
	return schema["format"] == "password" || strings.EqualFold(fmt.Sprint(schema[extSensitive]), "true")
}

// markSensitive adds to out the name of every property, at any depth of a
// schema, whose value is sensitive.
func markSensitive(schema any, defs map[string]any, out map[string]bool) {
	switch s := schema.(type) {
	case map[string]any:
		if props, ok := s["properties"].(map[string]any); ok {
			for name, prop := range props {
				if isSensitive(prop, defs) {
					out[name] = true
				}
			}
		}
		for _, v := range s {
			markSensitive(v, defs, out)
		}
	case []any:
		for _, v := range s {
			markSensitive(v, defs, out)
		}
	}
}

func extension(op *v3.Operation, key string) *yaml.Node {
	if op.Extensions == nil {
		return nil
	}
	n, ok := op.Extensions.Get(key)
	if !ok {
		return nil
	}
	return n
}

func resolve(schema map[string]any) (*jsonschema.Resolved, error) {
	raw, err := json.Marshal(schema)
	if err != nil {
		return nil, err
	}
	var js jsonschema.Schema
	if err := json.Unmarshal(raw, &js); err != nil {
		return nil, err
	}
	return js.Resolve(nil)
}
