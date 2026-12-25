package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/pb33f/libopenapi/datamodel/high/base"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"
)

// An inliner renders schemas with every $ref replaced by what it names. The
// loader leaves some in place: those of a union with a discriminator, and
// those of a schema that refers back to itself. A mark behind one must
// count too.
type inliner struct {
	doc *v3.Document
	// defs holds the schemas that refer back to themselves, by name. A $ref
	// to one is left as "#/$defs/<name>", so defs belongs under "$defs" in
	// the schema an agent sees.
	defs   map[string]any
	copied int
}

const componentRef = "#/components/schemas/"

// maxCopies is how many $refs one tool's schemas have replaced. Schemas
// that all refer to each other would otherwise grow without end; the rest
// goes to defs.
const maxCopies = 200

// errRef is a $ref writgate can't follow.
var errRef = errors.New("can't follow a $ref")

// schema renders a schema and tidies it into the JSON Schema an agent sees.
func (in *inliner) schema(sp *base.SchemaProxy) (map[string]any, error) {
	m, err := render(sp)
	if err != nil {
		return nil, err
	}
	var open []string
	if name, ok := strings.CutPrefix(sp.GetReference(), componentRef); ok && sp.IsReference() {
		open = []string{name}
	}
	if err := in.follow(m, open); err != nil {
		return nil, err
	}
	tidy(m)
	return m, nil
}

// follow replaces the $refs in a schema. open are the ones it is inside of.
func (in *inliner) follow(v any, open []string) (err error) {
	if list, ok := v.([]any); ok {
		for _, item := range list {
			if err := in.follow(item, open); err != nil {
				return err
			}
		}
		return nil
	}
	t, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	ref, ok := t["$ref"].(string)
	if !ok {
		// Spring names the subtypes of a schema only here, so their marks
		// are found through defs.
		if d, ok := t["discriminator"].(map[string]any); ok {
			mapping, _ := d["mapping"].(map[string]any)
			for _, kind := range slices.Sorted(maps.Keys(mapping)) {
				if s, ok := mapping[kind].(string); ok && t["oneOf"] == nil && t["anyOf"] == nil {
					if err := in.define(strings.TrimPrefix(s, componentRef)); err != nil {
						return err
					}
				}
			}
		}
		eachSchema(t, func(v any) {
			if err == nil {
				err = in.follow(v, open)
			}
		})
		return err
	}
	name, ok := strings.CutPrefix(ref, componentRef)
	if !ok {
		return fmt.Errorf("%w: %s", errRef, ref)
	}
	if slices.Contains(open, name) || in.copied >= maxCopies {
		t["$ref"] = "#/$defs/" + name
		return in.define(name)
	}
	in.copied++
	target, err := in.component(name)
	if err != nil {
		return err
	}
	if err := in.follow(target, append(slices.Clone(open), name)); err != nil {
		return err
	}
	delete(t, "$ref")
	if len(t) > 0 { // what stands beside it
		target = map[string]any{"allOf": []any{maps.Clone(t), target}}
		clear(t)
	}
	maps.Copy(t, target)
	return nil
}

func (in *inliner) define(name string) error {
	if in.defs[name] != nil {
		return nil
	}
	if in.defs == nil {
		in.defs = map[string]any{}
	}
	in.defs[name] = map[string]any{} // so that it isn't defined again inside itself
	target, err := in.component(name)
	if err != nil {
		return err
	}
	if err := in.follow(target, []string{name}); err != nil {
		return err
	}
	tidy(target)
	in.defs[name] = target
	return nil
}

// component renders the named schema a $ref points at.
func (in *inliner) component(name string) (map[string]any, error) {
	plain, err := url.PathUnescape(strings.NewReplacer("~1", "/", "~0", "~").Replace(name))
	if err == nil && in.doc != nil && in.doc.Components != nil && in.doc.Components.Schemas != nil {
		if sp, ok := in.doc.Components.Schemas.Get(plain); ok {
			return render(sp)
		}
	}
	return nil, fmt.Errorf("%w: %s%s", errRef, componentRef, name)
}

// render decodes a schema as the loader writes it, with most $refs
// replaced.
func render(sp *base.SchemaProxy) (map[string]any, error) {
	if sp == nil {
		return map[string]any{}, nil
	}
	s := sp.Schema()
	if s == nil {
		if err := sp.GetBuildError(); err != nil {
			return nil, fmt.Errorf("build schema: %w", err)
		}
		return map[string]any{}, nil
	}
	b, err := s.MarshalJSONInline()
	if err != nil {
		if b, err = s.MarshalJSON(); err != nil { // keeps the $refs
			return nil, fmt.Errorf("inline schema: %w", err)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("decode schema: %w", err)
	}
	return m, nil
}

// eachSchema calls f with every value in a schema that can be or hold
// another one. Keys under "properties" are field names, not keywords, so
// their values are passed one by one.
func eachSchema(t map[string]any, f func(any)) {
	// In order, so that a spec gives the same schema every time.
	for _, k := range slices.Sorted(maps.Keys(t)) {
		val := t[k]
		switch k {
		case "properties", "patternProperties", "$defs", "definitions":
			if props, ok := val.(map[string]any); ok {
				for _, name := range slices.Sorted(maps.Keys(props)) {
					f(props[name])
				}
			}
		case "default", "example", "examples", "enum", "const": // values, not schemas
		default:
			f(val)
		}
	}
}

// tidy rewrites a schema in place:
//   - joins what stood beside a $ref with what the $ref names;
//   - drops "title" (FastAPI adds one to every field, which is noise for an agent);
//   - collapses anyOf [X, {type: null}] to X, since an omitted optional
//     argument already means "no value";
//   - converts OpenAPI 3.0 forms to JSON Schema 2020-12: drops "nullable" and
//     "discriminator",
//     and turns boolean exclusiveMinimum/exclusiveMaximum into numbers.
//
// Keys under "properties" are field names, not keywords, so a field called
// "title" survives.
func tidy(v any) {
	switch t := v.(type) {
	case map[string]any:
		joinSiblings(t)
		collapseNullable(t) // both first, so keywords they pull up are tidied too
		delete(t, "title")
		delete(t, "nullable")
		delete(t, "discriminator")
		fixExclusive(t, "exclusiveMinimum", "minimum")
		fixExclusive(t, "exclusiveMaximum", "maximum")
		eachSchema(t, tidy)
	case []any:
		for _, item := range t {
			tidy(item)
		}
	}
}

// notes are the keywords that say something about a value without limiting
// it, so one beside a $ref can replace the one behind it.
var notes = []string{"title", "description", "default", "example", "examples", "deprecated", "readOnly", "writeOnly"}

// joinSiblings undoes {allOf: [siblings, schema]}, which is how the loader
// keeps keywords written beside a $ref, when the two don't limit the same
// thing. The siblings win, except that a mark on either counts.
func joinSiblings(t map[string]any) {
	list, ok := t["allOf"].([]any)
	if !ok || len(list) != 2 || len(t) != 1 {
		return
	}
	siblings, ok1 := list[0].(map[string]any)
	schema, ok2 := list[1].(map[string]any)
	if !ok1 || !ok2 {
		return
	}
	for k := range siblings {
		if _, both := schema[k]; both && k != extSensitive && !slices.Contains(notes, k) {
			return
		}
	}
	marked := isMarked(siblings) || isMarked(schema)
	delete(t, "allOf")
	for _, m := range []map[string]any{schema, siblings} {
		for k, v := range m {
			t[k] = v
		}
	}
	if marked {
		t[extSensitive] = true
	}
}

// collapseNullable turns {anyOf: [X, {type: null}]} into X, keeping any
// keywords (such as description or default) set next to the anyOf.
func collapseNullable(t map[string]any) {
	alts, ok := t["anyOf"].([]any)
	if !ok || len(alts) != 2 {
		return
	}
	for i, alt := range alts {
		am, ok := alt.(map[string]any)
		if !ok || am["type"] != "null" || len(am) != 1 {
			continue
		}
		other, ok := alts[1-i].(map[string]any)
		if !ok {
			return
		}
		delete(t, "anyOf")
		for k, val := range other {
			if _, exists := t[k]; !exists {
				t[k] = val
			}
		}
		return
	}
}

// fixExclusive converts OpenAPI 3.0's boolean exclusive bounds.
func fixExclusive(t map[string]any, excl, bound string) {
	b, ok := t[excl].(bool)
	if !ok {
		return
	}
	delete(t, excl)
	if b {
		if n, ok := t[bound]; ok {
			t[excl] = n
			delete(t, bound)
		}
	}
}
