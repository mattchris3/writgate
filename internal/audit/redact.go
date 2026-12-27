package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/mattchris3/writgate/internal/decimal"
	"github.com/mattchris3/writgate/internal/secret"
)

// Marker replaces a sensitive value.
const Marker = "[redacted]"

// MaxBody is the most of a response body a record holds.
const MaxBody = 16 << 10

// A Redactor removes sensitive values from one call's records. It works
// two ways: a field whose name is marked sensitive has its value replaced
// wherever that field appears, and every value replaced that way is then
// also replaced wherever else it turns up, such as in an API's error
// message that echoes it back, a field name, or a URL that encodes it.
// Values shorter than secret.MinLen are only masked in their own field:
// replacing every "123" would wreck the record.
type Redactor struct {
	fields  map[string]bool // in lower case: an API may not spell them as its spec does
	whole   bool            // a whole reply is marked
	inText  *regexp.Regexp  // a marked field with its value in text, such as JSON held as text
	secrets secret.Set
	keep    map[string]bool // names from the spec, which are no secrets
	numbers map[string]bool // marked numbers, however they are written
	loose   []string        // the values as Typed compares them
	paths   []string
	seen    map[string]bool // the paths, and those left out of them
	more    int             // how many were left out
}

// MaxPaths is the most a record's "redacted" list names.
const MaxPaths = 100

// NewRedactor returns a Redactor for a tool's sensitive field names.
// secrets are extra values to remove on sight, such as the upstream API key.
func NewRedactor(fields map[string]bool, secrets ...string) *Redactor {
	r := &Redactor{fields: map[string]bool{}, numbers: map[string]bool{}, whole: fields[""]}
	var names []string
	for name, marked := range fields {
		if marked && name != "" {
			r.fields[strings.ToLower(name)] = true
			names = append(names, regexp.QuoteMeta(name))
		}
	}
	if len(names) > 0 {
		r.inText = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_]|%[0-9A-F]{2})(?:` + strings.Join(names, "|") + `)(?:[\\"'\])]|%5D|%22)*\s*(?:[:=>]|%3[ADE])`)
	}
	for _, s := range secrets {
		r.learn(s)
	}
	return r
}

// Keep leaves a field name alone, at this path, even where it reads like a
// marked value: it comes from the spec.
func (r *Redactor) Keep(path string) {
	if r.keep == nil {
		r.keep = map[string]bool{}
	}
	r.keep[path] = true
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
	if out != s {
		r.Mark(path)
	}
	return out
}

const withheldReason = "[not logged: it holds a marked value]"

// Typed is Text for what a person typed. They write an account number in
// groups, or in lower case, so text with a value in it in another form is
// left out whole.
func (r *Redactor) Typed(path, s string) string {
	out := r.Text(path, s)
	typed := squash(out)
	for _, v := range r.loose {
		if strings.Contains(typed, v) {
			r.Mark(path)
			return withheldReason
		}
	}
	return out
}

// squash keeps the letters and digits of s, in lower case.
func squash(s string) string {
	return strings.Map(func(c rune) rune {
		if unicode.IsLetter(c) || unicode.IsDigit(c) {
			return unicode.ToLower(c)
		}
		return -1
	}, s)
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
	if r.whole { // the whole body is marked
		r.Mark("response.body")
		res.Body, _ = encode(Marker)
		return res
	}
	body = bytes.TrimPrefix(body, []byte("\ufeff")) // a byte-order mark
	if red, ok := r.JSON("response.body", body); ok && !cut {
		if len(red) <= MaxBody {
			res.Body = red
			return res
		}
		text = string(red)
	} else if r.names(body) {
		// Without readable JSON nothing says where the value ends.
		r.Mark("response.body_text")
		text = withheldText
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

const withheldText = "[not logged: it names a sensitive field and is not one JSON value]"

// names reports whether text mentions a sensitive field.
func (r *Redactor) names(text []byte) bool {
	lower := strings.ToLower(unescape(string(text)))
	for name := range r.fields {
		if strings.Contains(lower, name) {
			return true
		}
	}
	return false
}

// Mark adds a path to the "redacted" list, for a value the caller replaced
// itself.
func (r *Redactor) Mark(path string) {
	switch {
	case r.seen[path]:
		return
	case r.seen == nil:
		r.seen = map[string]bool{}
	}
	r.seen[path] = true
	if len(r.paths) < MaxPaths {
		r.paths = append(r.paths, path)
	} else {
		r.more++
	}
}

// TakePaths returns the paths redacted since the last call, for one
// record's "redacted" list.
func (r *Redactor) TakePaths() []string {
	var out []string
	for _, p := range r.paths {
		// A path holds field names, and one of those can be a secret.
		if p = Shorten(r.scrubString(p), maxPath); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if r.more > 0 {
		out = append(out, fmt.Sprintf("and %d more", r.more))
	}
	r.paths, r.seen, r.more = nil, nil, 0
	return out
}

const maxPath = 500

// mask replaces the value of every sensitive field and remembers it.
func (r *Redactor) mask(v any, path string) any {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			p := path + "." + k
			if r.fields[strings.ToLower(k)] {
				r.learnAll(t[k])
				t[k] = Marker
				r.Mark(p)
				continue
			}
			t[k] = r.mask(t[k], p)
		}
	case []any:
		for i := range t {
			t[i] = r.mask(t[i], fmt.Sprintf("%s[%d]", path, i))
		}
	case string:
		return r.maskText(t, path)
	}
	return v
}

var escapes = regexp.MustCompile(`(?:\\+u[0-9A-Fa-f]{4})+`)

// unescape reads JSON's \u00fa and the like, to find a field by its name.
func unescape(s string) string {
	return escapes.ReplaceAllStringFunc(s, func(run string) string {
		var units []uint16
		for _, u := range strings.Split(run, "u")[1:] {
			n, _ := strconv.ParseUint(strings.TrimRight(u, `\`), 16, 16)
			units = append(units, uint16(n))
		}
		return string(utf16.Decode(units))
	})
}

// maskText masks the marked fields in text: in JSON one by one, and for
// anything else, such as "number=4111", all of it.
func (r *Redactor) maskText(s, path string) string {
	if r.inText == nil || !r.inText.MatchString(unescape(s)) {
		return s
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) == nil {
		if _, err := dec.Token(); err == io.EOF {
			if b, err := encode(r.mask(v, path)); err == nil {
				return string(b)
			}
		}
	}
	// Nothing says where the value ends. The same text can be in the URL or
	// the key, and what follows the name in a reply.
	r.learn(s)
	for _, at := range r.inText.FindAllStringIndex(s, -1) {
		spaced := at[1] < len(s) && s[at[1]] == ' '
		value := strings.TrimLeft(s[at[1]:], " \t\r\n\\")
		quoted := len(value) > 1 && (value[0] == '"' || value[0] == '\'')
		if quoted {
			if end := strings.IndexByte(value[1:], value[0]); end > 0 {
				r.learn(strings.TrimRight(value[1:end+1], `\`))
			}
		}
		rest := strings.Trim(value, " \t\r\n\\\"'<>{}()[],;")
		r.learn(rest)
		if end := strings.IndexAny(rest, " \t\r\n\\\"'<>{}()[],;&"); end > 0 {
			// "name:Smithson" is a search. "Name: customer moved" is prose,
			// and taking its first word for a value would mask it all over
			// the record.
			if quoted || !spaced || strings.ContainsAny(rest[:end], "0123456789@") {
				r.learn(rest[:end])
			}
			if numberText.MatchString(rest[:end]) {
				r.learnNumber(rest[:end])
			}
		}
	}
	r.Mark(path)
	return Marker
}

// scrub replaces remembered values wherever they appear in strings and numbers.
func (r *Redactor) scrub(v any, path string) any {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			name := k
			if !r.keep[path+"."+k] {
				name = r.Text(path, k)
			}
			v := r.scrub(t[k], path+"."+name)
			if name != k {
				delete(t, k)
				for base, n := name, 2; ; n++ { // keep both when two names become one
					if _, taken := t[name]; !taken {
						break
					}
					name = fmt.Sprintf("%s (%d)", base, n)
				}
			}
			t[name] = v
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
		if r.numbers[decimal.Canonical(strings.TrimLeft(t.String(), "-"))] {
			r.Mark(path)
			return Marker
		}
		if s := r.Text(path, t.String()); s != t.String() {
			return s
		}
	}
	return v
}

func (r *Redactor) scrubString(s string) string {
	s = r.secrets.Scrub(s, Marker)
	if len(r.numbers) == 0 {
		return s
	}
	return numberInText.ReplaceAllStringFunc(s, func(n string) string {
		if r.numbers[decimal.Canonical(n)] {
			return Marker
		}
		return n
	})
}

var numberInText = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?`)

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
		if s := strings.TrimSpace(t); numberText.MatchString(s) {
			r.learnNumber(s)
		}
	case json.Number:
		r.learn(t.String())
		r.learnNumber(t.String())
	}
}

func (r *Redactor) learn(s string) {
	if s != Marker {
		r.secrets.Add(s)
		if v := squash(s); len(v) >= secret.MinLen {
			r.loose = append(r.loose, v)
		}
	}
}

var numberText = regexp.MustCompile(`^[+-]?[0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?$`)

// learnNumber remembers a number in the other ways it can be written:
// 4111111111111111 can come back as 4111111111111111.0 or 4.1…e+15, and
// "0012345678" as 12345678. The sign is left out, as text can't tell one
// from a dash.
func (r *Redactor) learnNumber(s string) {
	s = strings.TrimLeft(s, "+-")
	if plain, ok := decimal.Plain(s); ok {
		if len(plain) < secret.MinLen {
			return // short, like any other value
		}
		r.learn(plain)
	} else if len(s) < secret.MinLen {
		return
	}
	r.numbers[decimal.Canonical(s)] = true
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
