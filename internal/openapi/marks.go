package openapi

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pb33f/go-yaml"
)

// markPrefix starts every extension writgate reads from a spec.
const markPrefix = "x-writgate-"

// place is a kind of object in an OpenAPI document that a mark can be on.
type place string

const (
	onOperation place = "an operation"
	onParameter place = "a parameter"
	onSchema    place = "a schema"
	onHeader    place = "a response header" // never logged, so a mark is harmless
	elsewhere   place = "this place"
)

// marks says which marks count where.
var marks = map[string][]place{
	"x-writgate-name":        {onOperation},
	"x-writgate-destructive": {onOperation},
	"x-writgate-lookup":      {onOperation},
	"x-writgate-identity":    {onOperation},
	"x-writgate-sensitive":   {onParameter, onSchema, onHeader},
}

// checkMarks finds the marks writgate would not act on: in the wrong place,
// misspelled, or neither true nor false. Whoever wrote one believes that a
// value is kept out of the log or that a call is guarded, so it must not be
// passed over in silence.
func checkMarks(root *yaml.Node) error {
	c := &markCheck{seen: map[*yaml.Node]bool{}}
	if root != nil && root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	c.object(root, elsewhere, "")
	return errors.Join(c.errs...)
}

type markCheck struct {
	errs []error
	seen map[*yaml.Node]bool // a YAML alias can point back at its parent
}

// each calls f with every key and value of a mapping.
func each(n *yaml.Node, f func(key string, v *yaml.Node)) {
	if n == nil || n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		v := n.Content[i+1]
		if v.Kind == yaml.AliasNode {
			v = v.Alias
		}
		f(n.Content[i].Value, v)
	}
}

// object checks one object of the document and everything in it.
func (c *markCheck) object(n *yaml.Node, at place, path string) {
	if n == nil {
		return
	}
	if n.Kind == yaml.SequenceNode {
		for i, item := range n.Content {
			if item.Kind == yaml.AliasNode {
				item = item.Alias
			}
			c.object(item, at, fmt.Sprintf("%s[%d]", path, i))
		}
		return
	}
	if n.Kind != yaml.MappingNode || c.seen[n] {
		return
	}
	c.seen[n] = true
	defer delete(c.seen, n)

	// all checks the values of a map whose keys are names someone chose.
	all := func(m *yaml.Node, at place, path string) {
		each(m, func(name string, v *yaml.Node) { c.object(v, at, path+"."+name) })
	}
	refers := false
	each(n, func(key string, v *yaml.Node) {
		refers = refers || key == "$ref" && v.Kind == yaml.ScalarNode
	})
	each(n, func(key string, v *yaml.Node) {
		path := strings.TrimPrefix(path+"."+key, ".")
		switch {
		case strings.HasPrefix(strings.ToLower(key), markPrefix):
			c.mark(key, v, at, path)
			// Beside a $ref only the marks of a schema are read.
			if refers && at != onSchema {
				c.errs = append(c.errs, fmt.Errorf("%s: %s has no effect beside a $ref; put it on what the $ref names", path, key))
			}
			return
		case strings.HasPrefix(key, "x-"):
			return
		}
		if at == onSchema {
			switch key {
			case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas":
				all(v, onSchema, path)
				if key == "$defs" || key == "definitions" {
					each(v, func(name string, schema *yaml.Node) { c.alias(schema, path+"."+name) })
				}
			case "default", "example", "examples", "enum", "const": // values
			default:
				c.object(v, onSchema, path)
			}
			return
		}
		switch key {
		case "schema":
			c.object(v, onSchema, path)
		case "schemas":
			all(v, onSchema, path)
			each(v, func(name string, schema *yaml.Node) { c.alias(schema, path+"."+name) })
		case "parameters":
			if v.Kind == yaml.SequenceNode {
				c.object(v, onParameter, path)
			} else { // under components
				all(v, onParameter, path)
			}
		case "headers":
			all(v, onHeader, path)
		case "get", "put", "post", "delete", "options", "head", "patch", "trace":
			c.object(v, onOperation, path)
		case "paths", "webhooks", "pathItems", "callbacks", "content", "responses", "requestBodies":
			all(v, elsewhere, path)
		case "example", "examples":
		default:
			c.object(v, elsewhere, path)
		}
	})
}

// alias refuses a mark on a named schema that is only a $ref to another:
// it is lost when a third one refers to it.
func (c *markCheck) alias(schema *yaml.Node, path string) {
	marked, refers := "", false
	each(schema, func(key string, v *yaml.Node) {
		refers = refers || key == "$ref" && v.Kind == yaml.ScalarNode
		if key == "x-writgate-sensitive" && !strings.EqualFold(v.Value, "false") || key == "format" && v.Value == "password" {
			marked = key
		}
	})
	if refers && marked != "" {
		c.errs = append(c.errs, fmt.Errorf("%s: %s has no effect on a named schema that is only a $ref; put it on the schema that the $ref names", path, marked))
	}
}

// mark checks one mark.
func (c *markCheck) mark(key string, v *yaml.Node, at place, path string) {
	places, known := marks[key]
	if !known {
		c.errs = append(c.errs, fmt.Errorf("%s: writgate knows no mark %q", path, key))
		return
	}
	found := false
	for _, p := range places {
		found = found || p == at
	}
	if !found {
		c.errs = append(c.errs, fmt.Errorf("%s: %s has no effect on %s, only on %s", path, key, at, places[0]))
		if key == "x-writgate-sensitive" {
			c.errs[len(c.errs)-1] = fmt.Errorf("%s: %s has no effect on %s; put it on the schema, a field in it, or a parameter", path, key, at)
		}
		return
	}
	if key == "x-writgate-sensitive" || key == "x-writgate-destructive" {
		if s := strings.ToLower(v.Value); s != "true" && s != "false" {
			c.errs = append(c.errs, fmt.Errorf("%s: %s must be true or false", path, key))
		}
	}
}
