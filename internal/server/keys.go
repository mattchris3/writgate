package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// MinHTTPKey is the shortest key accepted, for programs and for people.
const MinHTTPKey = 16

// NamedKey is a bearer key and whose it is: a program that calls tools, or
// a person who approves calls. The name is what the audit log says.
type NamedKey struct {
	Name string
	Key  string
}

var keyName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// ParseKeys reads "name=key,name=key". Each name has a key of its own, or
// the log couldn't say whose it was. inUse are the keys that may not be
// among them, such as the API key.
func ParseKeys(s string, inUse ...string) ([]NamedKey, error) {
	var out []NamedKey
	for i, part := range strings.Split(s, ",") {
		name, key, ok := strings.Cut(strings.TrimSpace(part), "=")
		// Nothing of the text is repeated, not even the name: with the two
		// swapped, or a key that ends in "=", that is the key.
		switch {
		case !ok || !keyName.MatchString(name):
			return nil, fmt.Errorf("entry %d is not name=key, with a name of letters, digits and . _ @ -", i+1)
		case len(key) < MinHTTPKey:
			return nil, fmt.Errorf("the key in entry %d must be at least %d characters", i+1, MinHTTPKey)
		case strings.ContainsFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }):
			return nil, fmt.Errorf("the key in entry %d has a space or a character outside ASCII", i+1)
		case slices.Contains(inUse, key):
			return nil, fmt.Errorf("the key in entry %d is also used for something else, a program or the API; it needs its own", i+1)
		case slices.ContainsFunc(out, func(k NamedKey) bool { return strings.EqualFold(k.Name, name) }):
			return nil, fmt.Errorf("entry %d has the same name as an earlier one", i+1)
		case slices.ContainsFunc(out, func(k NamedKey) bool { return k.Key == key }):
			return nil, fmt.Errorf("entry %d has the same key as an earlier one", i+1)
		}
		out = append(out, NamedKey{Name: name, Key: key})
	}
	return out, nil
}

// whose returns a function that finds the name a key belongs to. It
// compares hashes, and all of them, so the time it takes says nothing about
// the keys, not even their length.
func whose(keys []NamedKey) func(key string) (name string, ok bool) {
	sums := make([][sha256.Size]byte, len(keys))
	for i, k := range keys {
		sums[i] = sha256.Sum256([]byte(k.Key))
	}
	return func(key string) (name string, ok bool) {
		got := sha256.Sum256([]byte(key))
		for i := range sums {
			if subtle.ConstantTimeCompare(got[:], sums[i][:]) == 1 {
				name, ok = keys[i].Name, true
			}
		}
		return name, ok
	}
}
