package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Marker replaces a sensitive value.
const Marker = "[redacted]"

// MaxBody is the most of a response body a record holds.
const MaxBody = 16 << 10

// minSecret is the shortest value that is also searched for by content.
// Shorter values (a "1", a 4-digit code) match unrelated text by chance,
// and replacing those would wreck the record; they are still redacted in
// the field they were marked in.
const minSecret = 8

// A Redactor removes sensitive values from one call's records. It works
// two ways: a field whose name is marked sensitive has its value replaced
// wherever that field appears, and every value replaced that way is then
// also replaced wherever else it turns up, such as in an API's error
// message that echoes it back.
type Redactor struct {
	fields  map[string]bool
	secrets []string
	paths   []string
}

// NewRedactor returns a Redactor for a tool's sensitive field names.
// secrets are extra values to remove on sight, such as the upstream API key.
func NewRedactor(fields map[string]bool, secrets ...string) *Redactor {
	r := &Redactor{fields: fields}
	for _, s := range secrets {
		r.learn(s)
	}
	return r
}

// JSON redacts a JSON document. path names it in the "redacted" list, e.g.
// "arguments". ok is false when raw isn't one JSON value. Numbers are
// copied digit for digit; object keys come out sorted.
func (r *Redactor) JSON(path string, raw []byte) (out json.RawMessage, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	v = r.mask(v, path)
	v = r.scrub(v, path)
	b, err := encode(v)
	if err != nil {
		return nil, false
	}
	return b, true
}

// Text removes known sensitive values from a string.
func (r *Redactor) Text(path, s string) string {
	out := r.scrubString(s)
	if out != s && !slices.Contains(r.paths, path) {
		r.paths = append(r.paths, path)
	}
	return out
}

// Response builds the response part of an outcome record. cut says the
// body was already cut short when it was read.
func (r *Redactor) Response(status int, body []byte, cut bool) *Response {
	res := &Response{Status: status, Bytes: len(body), Truncated: cut}
	if len(bytes.TrimSpace(body)) == 0 {
		return res
	}
	// Redact first, then cut: cutting first could leave half a secret that
	// no longer matches.
	text := ""
	if red, ok := r.JSON("response.body", body); ok && !cut {
		if len(red) <= MaxBody {
			res.Body = red
			return res
		}
		text = string(red)
	} else {
		text = r.Text("response.body_text", strings.ToValidUTF8(string(body), "�"))
	}
	if len(text) > MaxBody {
		end := MaxBody
		for end > 0 && !utf8.RuneStart(text[end]) {
			end--
		}
		text, res.Truncated = text[:end], true
	}
	res.BodyText = text
	return res
}

// Mark adds a path to the "redacted" list, for a value the caller replaced
// itself.
func (r *Redactor) Mark(path string) {
	r.paths = append(r.paths, path)
}

// TakePaths returns the paths redacted since the last call, for one
// record's "redacted" list.
func (r *Redactor) TakePaths() []string {
	p := r.paths
	r.paths = nil
	return p
}

// mask replaces the value of every sensitive field and remembers it.
func (r *Redactor) mask(v any, path string) any {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			p := path + "." + k
			if r.fields[k] {
				r.learnAll(t[k])
				t[k] = Marker
				r.paths = append(r.paths, p)
				continue
			}
			t[k] = r.mask(t[k], p)
		}
	case []any:
		for i := range t {
			t[i] = r.mask(t[i], fmt.Sprintf("%s[%d]", path, i))
		}
	}
	return v
}

// scrub replaces remembered values wherever they appear in strings and numbers.
func (r *Redactor) scrub(v any, path string) any {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			t[k] = r.scrub(t[k], path+"."+k)
		}
	case []any:
		for i := range t {
			t[i] = r.scrub(t[i], fmt.Sprintf("%s[%d]", path, i))
		}
	case string:
		if t != Marker {
			return r.Text(path, t)
		}
	case json.Number:
		if s := r.Text(path, t.String()); s != t.String() {
			return s
		}
	}
	return v
}

func (r *Redactor) scrubString(s string) string {
	for _, secret := range r.secrets {
		s = strings.ReplaceAll(s, secret, Marker)
	}
	return s
}

// learnAll remembers every string and number inside a sensitive value.
func (r *Redactor) learnAll(v any) {
	switch t := v.(type) {
	case map[string]any:
		for _, item := range t {
			r.learnAll(item)
		}
	case []any:
		for _, item := range t {
			r.learnAll(item)
		}
	case string:
		r.learn(t)
	case json.Number:
		r.learn(t.String())
	}
}

func (r *Redactor) learn(s string) {
	if len(s) < minSecret || s == Marker {
		return
	}
	r.secrets = append(r.secrets, s)
	// Longest first, so a secret that contains another is replaced whole.
	sort.SliceStable(r.secrets, func(i, j int) bool { return len(r.secrets[i]) > len(r.secrets[j]) })
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
