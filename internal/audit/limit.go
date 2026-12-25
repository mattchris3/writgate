package audit

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// The most of what an agent sends that a record holds. Without a limit, a
// few oversized calls could fill the disk, and a log that can't be written
// stops every call.
const (
	MaxArguments = 16 << 10
	MaxText      = 2 << 10 // error texts
	MaxName      = 100     // tool and client names, which the agent picks
)

// cutPrefix starts the text that stands in for an argument too long to keep.
const cutPrefix = "[cut: "

// IsCut reports whether a logged argument stands in for a longer one.
func IsCut(arg json.RawMessage) bool {
	return strings.HasPrefix(string(arg), `"`+cutPrefix)
}

// Hidden reports whether part of a logged value is not what was sent.
func Hidden(value string) bool {
	return strings.Contains(value, Marker) || strings.Contains(value, cutPrefix)
}

// LimitArguments replaces the largest arguments with their size and hash
// until the rest fits in MaxArguments, so the ids in a call stay readable.
// args must already be redacted.
func LimitArguments(args json.RawMessage) json.RawMessage {
	if len(args) <= MaxArguments {
		return args
	}
	cut := func(v json.RawMessage) json.RawMessage {
		b, _ := encode(fmt.Sprintf("%s%d bytes, %s]", cutPrefix, len(v), hashLine(v)))
		return b
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(args, &fields) != nil {
		return cut(args)
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := len(fields[names[i]]), len(fields[names[j]])
		return a > b || a == b && names[i] < names[j]
	})
	size := len(args)
	for _, name := range names {
		if size <= MaxArguments {
			break
		}
		short := cut(fields[name])
		if len(short) >= len(fields[name]) {
			break // the rest are shorter still: it is the names that are long
		}
		size -= len(fields[name]) - len(short)
		fields[name] = short
	}
	out, err := encode(fields)
	if err != nil || len(out) > MaxArguments {
		return cut(args)
	}
	return out
}

// Shorten cuts s to at most limit bytes, between characters.
func Shorten(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	const more = "..."
	end := limit - len(more)
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + more
}
