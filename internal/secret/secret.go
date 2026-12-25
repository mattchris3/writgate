// Package secret finds secret values in text, in the forms they can take
// there: as they are, percent-encoded as in a URL, or escaped as in JSON,
// also JSON inside JSON.
package secret

import (
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MinLen is the shortest value worth searching for. A shorter one (a "1",
// a 4-digit code) matches unrelated text by chance.
const MinLen = 8

// Scrub replaces s in text with marker, whichever of its characters are
// percent-encoded or JSON-escaped. A value shorter than MinLen is left
// alone.
func Scrub(text, s, marker string) string {
	var set Set
	set.Add(s)
	return set.Scrub(text, marker)
}

// A Set searches for many secrets in one pass, so a reply full of marked
// values doesn't take longer for each one. The zero value is empty.
type Set struct {
	root node
}

// node is a place in a tree of the secrets, byte by byte.
type node struct {
	next map[byte]*node
	end  bool
	// rest holds the ends of secrets longer than maxDepth, so a very long
	// one doesn't take a node for every byte.
	rest []string
}

const maxDepth = 64

// Add adds a value to search for. One shorter than MinLen is ignored.
func (s *Set) Add(value string) {
	if len(value) < MinLen {
		return
	}
	n := &s.root
	for i := range len(value) {
		if i == maxDepth {
			for _, r := range n.rest {
				if r == value[i:] {
					return
				}
			}
			n.rest = append(n.rest, value[i:])
			return
		}
		if n.next == nil {
			n.next = map[byte]*node{}
		}
		child := n.next[value[i]]
		if child == nil {
			child = &node{}
			n.next[value[i]] = child
		}
		n = child
	}
	n.end = true
}

// Scrub replaces every secret in text with marker, the longest that fits
// first.
func (s *Set) Scrub(text, marker string) string {
	if s.root.next == nil {
		return text
	}
	var out strings.Builder
	from := 0
	for i := 0; i < len(text); {
		if end := s.match(text, i); end > i {
			out.WriteString(text[from:i])
			out.WriteString(marker)
			i, from = end, end
		} else {
			i++
		}
	}
	if from == 0 {
		return text
	}
	out.WriteString(text[from:])
	return out.String()
}

// place is how far one reading of the text has come.
type place struct {
	at   int
	node *node
	rest string // what is left of a long secret, once node is nil
}

// match returns where the longest secret that starts at text[start:] ends,
// or -1. Text can be read more than one way ("%25" is "%", or "%" followed
// by "25"), so it follows every reading at once.
func (s *Set) match(text string, start int) int {
	best := -1
	var buf [8]reading
	places := []place{{at: start, node: &s.root}}
	for len(places) > 0 {
		var next []place
		for _, p := range places {
			if p.node == nil && p.rest == "" || p.node != nil && p.node.end {
				best = max(best, p.at)
			}
			if p.node != nil {
				for _, r := range p.node.rest {
					next = append(next, place{at: p.at, rest: r})
				}
			}
			if p.at == len(text) || p.node == nil && p.rest == "" {
				continue
			}
			for _, r := range readings(text[p.at:], buf[:0]) {
				q, ok := p.step(r)
				if !ok {
					continue
				}
				seen := false
				for _, o := range next {
					seen = seen || o == q
				}
				if !seen {
					next = append(next, q)
				}
			}
		}
		places = next
	}
	return best
}

// step moves on by one character.
func (p place) step(r reading) (place, bool) {
	p.at += r.length
	for _, b := range r.char[:r.size] {
		switch {
		case p.node != nil:
			child := p.node.next[b]
			if child == nil {
				return p, false
			}
			p.node = child
		case p.rest != "" && p.rest[0] == b:
			p.rest = p.rest[1:]
		default:
			return p, false
		}
	}
	return p, true
}

// reading is one way to read the start of a text: as a character of size
// bytes that takes up length bytes of the text.
type reading struct {
	char   [utf8.UTFMax]byte
	size   int
	length int
}

// maxRun is the most backslashes read as one escape: JSON held as text
// seven times over. A longer row is read from further on, so that a very
// long one doesn't take forever.
const maxRun = 128

// readings appends the ways to read the start of text.
func readings(text string, out []reading) []reading {
	add := func(b byte, length int) { out = append(out, reading{[utf8.UTFMax]byte{b}, 1, length}) }
	add(text[0], 1)
	switch text[0] {
	case '+':
		add(' ', 1)
	case '%':
		if len(text) >= 3 {
			if b, err := strconv.ParseUint(text[1:3], 16, 8); err == nil {
				add(byte(b), 3)
			}
		}
	case '\\':
		// JSON inside JSON doubles the backslashes.
		n := 1
		for n < len(text) && n < maxRun && text[n] == '\\' {
			n++
		}
		for k := 2; k <= n; k *= 2 {
			add('\\', k)
		}
		if n == len(text) {
			break
		}
		if i := strings.IndexByte(`"/bfnrt`, text[n]); i >= 0 {
			add("\"/\b\f\n\r\t"[i], n+1)
			break
		}
		r, length := unicodeEscape(text, n)
		if length == 0 {
			break
		}
		if utf16.IsSurrogate(r) {
			low, more := rune(0), 0
			if end := length + n; end <= len(text) && strings.Trim(text[length:end], `\`) == "" {
				low, more = unicodeEscape(text[length:], n)
			}
			if r = utf16.DecodeRune(r, low); more == 0 || r == utf8.RuneError {
				break
			}
			length += more
		}
		c := reading{length: length}
		c.size = utf8.EncodeRune(c.char[:], r)
		out = append(out, c)
	}
	return out
}

// unicodeEscape reads the "u003d" after n backslashes.
func unicodeEscape(text string, n int) (r rune, length int) {
	if len(text) < n+5 || text[n] != 'u' {
		return 0, 0
	}
	v, err := strconv.ParseUint(text[n+1:n+5], 16, 16)
	if err != nil {
		return 0, 0
	}
	return rune(v), n + 5
}
