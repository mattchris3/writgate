// Package policy decides which tools an agent may call. It implements
// docs/SPEC.md section 4: allow, ask and deny lists of tool-name patterns and
// the groups "readonly" and "destructive". Deny is the default, deny beats ask,
// and ask beats allow.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Tool is what the policy needs to know about a tool. *tools.Tool
// satisfies it.
type Tool interface {
	Name() string
	ReadOnly() bool    // in the group "readonly"
	Destructive() bool // in the group "destructive"
}

// Group names a rule can use in place of a tool-name pattern.
const (
	GroupReadOnly    = "readonly"
	GroupDestructive = "destructive"
)

// Policy is a parsed writgate.yaml.
type Policy struct {
	Allow []string
	Ask   []string // each call waits for a person
	Deny  []string
	// Digest identifies the policy in the audit log: "sha256:<hex>" of the
	// file it was parsed from, or "default" for the built-in policy.
	Digest string
}

// Decision is the result of checking one tool: allowed, ask a person, or
// neither. Allowed is false when Ask is true, so code that only looks at
// Allowed sends nothing. Rule is written to the audit
// log, so a reader can see why a call was allowed or denied.
type Decision struct {
	Allowed bool
	// Rule is the rule that decided, as "allow <rule>", "ask <rule>" or "deny <rule>",
	// e.g. "deny cancel_*" or "allow readonly". When no rule matches it is
	// "default deny".
	Rule string
	Ask  bool
}

// Default is the policy used when no --policy file is given: only readonly
// tools are allowed.
func Default() *Policy {
	return &Policy{Allow: []string{GroupReadOnly}, Digest: "default"}
}

// Load reads and parses a policy file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	return p, nil
}

// file is the YAML shape. Allow is a pointer so a missing "allow" can be
// told apart from an empty one.
type file struct {
	Allow *[]string `yaml:"allow"`
	Ask   []string  `yaml:"ask"`
	Deny  []string  `yaml:"deny"`
}

// A rule may use the characters of a tool name, plus "*".
var ruleChars = regexp.MustCompile(`^[A-Za-z0-9_*-]+$`)

var unknownField = regexp.MustCompile(`field (\S+) not found in type \S+`)

// Parse parses a policy from YAML. It rejects unknown keys, empty rules,
// and rules with characters a tool name can't contain, so a typo fails at
// startup instead of silently allowing or denying.
//
// A policy must have an "allow" list, even an empty one: without it every
// tool would be denied, which is more likely a mistake (a deny-only file
// written as if the default were allow) than the intent.
func Parse(data []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f file
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the policy is empty")
		}
		// yaml reports a typo as "field alow not found in type policy.file".
		msg := unknownField.ReplaceAllString(err.Error(), `unknown key "$1": expected allow, ask or deny`)
		return nil, errors.New(strings.TrimPrefix(msg, "yaml: "))
	}
	// A second document would be ignored, and its deny list with it.
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New(`more than one YAML document: put every rule in one, with no "---" between them`)
	}
	if f.Allow == nil {
		return nil, errors.New(`no "allow" list: nothing is allowed unless a rule allows it`)
	}
	sum := sha256.Sum256(data)
	p := &Policy{Allow: *f.Allow, Ask: f.Ask, Deny: f.Deny, Digest: "sha256:" + hex.EncodeToString(sum[:])}
	if err := checkRules("allow", p.Allow); err != nil {
		return nil, err
	}
	if err := checkRules("ask", p.Ask); err != nil {
		return nil, err
	}
	if err := checkRules("deny", p.Deny); err != nil {
		return nil, err
	}
	return p, nil
}

func checkRules(list string, rules []string) error {
	for _, rule := range rules {
		if !ruleChars.MatchString(rule) {
			return fmt.Errorf("%s rule %q: use a tool name, with * as a wildcard, or the group %s or %s",
				list, rule, GroupReadOnly, GroupDestructive)
		}
	}
	return nil
}

// Check reports the rules that match none of the tools. Such a rule is most
// likely a typo, and a misspelled deny rule would leave its tool allowed.
// The groups may match nothing: an API can have no writes.
func Check[T Tool](p *Policy, tools []T) error {
	var unused []string
	find := func(list string, rules []string) {
		for _, rule := range rules {
			if rule == GroupReadOnly || rule == GroupDestructive ||
				slices.ContainsFunc(tools, func(t T) bool { return applies(rule, t) }) {
				continue
			}
			unused = append(unused, fmt.Sprintf("%s rule %q", list, rule))
		}
	}
	find("allow", p.Allow)
	find("ask", p.Ask)
	find("deny", p.Deny)
	if len(unused) > 0 {
		return fmt.Errorf("%s: no tool has that name (`writgate tools SPEC` lists them)", strings.Join(unused, ", "))
	}
	return nil
}

// Decide checks one tool. Deny wins over ask and ask over allow, whatever the
// order in the file, and a tool no rule matches is denied. The rule reported
// is the first match in list order, in the list that decided.
func (p *Policy) Decide(t Tool) Decision {
	for _, rule := range p.Deny {
		if applies(rule, t) {
			return Decision{Allowed: false, Rule: "deny " + rule}
		}
	}
	for _, rule := range p.Ask {
		if applies(rule, t) {
			return Decision{Ask: true, Rule: "ask " + rule}
		}
	}
	for _, rule := range p.Allow {
		if applies(rule, t) {
			return Decision{Allowed: true, Rule: "allow " + rule}
		}
	}
	return Decision{Allowed: false, Rule: "default deny"}
}

// applies reports whether a rule covers a tool. A group name is never
// treated as a pattern. Groups come from what the operation does (its HTTP
// method and x-writgate-destructive), not from what the tool is called.
func applies(rule string, t Tool) bool {
	switch rule {
	case GroupReadOnly:
		return t.ReadOnly()
	case GroupDestructive:
		return t.Destructive()
	default:
		return match(rule, t.Name())
	}
}

// match reports whether a tool name matches a pattern, where '*' matches
// any run of characters, including none. Matching is case-sensitive.
func match(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	first, last := parts[0], parts[len(parts)-1]
	// Checking the combined length keeps the prefix and suffix from
	// overlapping, e.g. "a*a" must not match "a".
	if len(name) < len(first)+len(last) || !strings.HasPrefix(name, first) || !strings.HasSuffix(name, last) {
		return false
	}
	rest := name[len(first) : len(name)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(rest, part)
		if i < 0 {
			return false
		}
		rest = rest[i+len(part):]
	}
	return true
}
