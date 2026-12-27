package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattchris3/writgate/internal/tools"
)

// *tools.Tool must satisfy Tool, so serve can pass tools straight in.
var _ Tool = (*tools.Tool)(nil)

type fakeTool struct {
	name        string
	readOnly    bool
	destructive bool
}

func (f fakeTool) Name() string      { return f.name }
func (f fakeTool) ReadOnly() bool    { return f.readOnly }
func (f fakeTool) Destructive() bool { return f.destructive }

// The six tools of the demo payments API.
var (
	createCharge = fakeTool{name: "create_charge", destructive: true}
	listCharges  = fakeTool{name: "list_charges", readOnly: true}
	getCharge    = fakeTool{name: "get_charge", readOnly: true}
	createRefund = fakeTool{name: "create_refund", destructive: true}
	listRefunds  = fakeTool{name: "list_refunds", readOnly: true}
	cancelRefund = fakeTool{name: "cancel_refund", destructive: true}
	// A write marked x-writgate-destructive: false: in neither group.
	tagCharge = fakeTool{name: "tag_charge"}
)

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"create_refund", "create_refund", true},
		{"create_refund", "create_refunds", false},
		{"create_refund", "Create_Refund", false}, // case-sensitive
		{"*", "anything", true},
		{"*", "", true},
		{"create_*", "create_charge", true},
		{"create_*", "create_", true}, // * matches nothing too
		{"create_*", "recreate_charge", false},
		{"*_refund", "cancel_refund", true},
		{"*_refund", "cancel_refunds", false},
		{"list_*_v2", "list_charges_v2", true},
		{"list_*_v2", "list_charges_v3", false},
		{"*charge*", "list_charges", true},
		{"a*b*c", "abc", true},
		{"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxcyyb", false},
		{"**", "x", true},
		{"a*a", "a", false}, // prefix and suffix must not overlap
		{"a*a", "aa", true},
		{"readonly", "readonly", true}, // match itself knows nothing of groups
	}
	for _, tt := range tests {
		if got := match(tt.pattern, tt.name); got != tt.want {
			t.Errorf("match(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}

func TestDecide(t *testing.T) {
	tests := []struct {
		name   string
		policy *Policy
		tool   fakeTool
		want   Decision
	}{
		// Default policy: only readonly.
		{"default allows readonly", Default(), listCharges, Decision{Allowed: true, Rule: "allow readonly"}},
		{"default denies writes", Default(), createRefund, Decision{Allowed: false, Rule: "default deny"}},
		{"default denies a non-destructive write", Default(), tagCharge, Decision{Allowed: false, Rule: "default deny"}},

		// The demo policy.
		{"demo: readonly", demo(), getCharge, Decision{Allowed: true, Rule: "allow readonly"}},
		{"demo: named tool", demo(), createRefund, Decision{Allowed: true, Rule: "allow create_refund"}},
		{"demo: other writes denied", demo(), createCharge, Decision{Allowed: false, Rule: "default deny"}},
		{"demo: cancel denied", demo(), cancelRefund, Decision{Allowed: false, Rule: "default deny"}},

		// Deny wins, whatever the order.
		{"deny beats allow", &Policy{Allow: []string{"create_refund"}, Deny: []string{"create_refund"}}, createRefund, Decision{Allowed: false, Rule: "deny create_refund"}},
		{"deny group beats named allow", &Policy{Allow: []string{"create_refund"}, Deny: []string{"destructive"}}, createRefund, Decision{Allowed: false, Rule: "deny destructive"}},
		{"deny wildcard beats allow *", &Policy{Allow: []string{"*"}, Deny: []string{"cancel_*"}}, cancelRefund, Decision{Allowed: false, Rule: "deny cancel_*"}},
		{"allow * still allows the rest", &Policy{Allow: []string{"*"}, Deny: []string{"cancel_*"}}, createCharge, Decision{Allowed: true, Rule: "allow *"}},

		// Ask sits between them.
		{"ask", &Policy{Allow: []string{"readonly"}, Ask: []string{"create_refund"}}, createRefund, Decision{Ask: true, Rule: "ask create_refund"}},
		{"ask beats allow", &Policy{Allow: []string{"*"}, Ask: []string{"create_*"}}, createRefund, Decision{Ask: true, Rule: "ask create_*"}},
		{"deny beats ask", &Policy{Ask: []string{"create_refund"}, Deny: []string{"destructive"}}, createRefund, Decision{Rule: "deny destructive"}},
		{"ask leaves the rest denied", &Policy{Ask: []string{"create_refund"}}, cancelRefund, Decision{Rule: "default deny"}},
		{"ask about reads", &Policy{Allow: []string{"*"}, Ask: []string{"readonly"}}, getCharge, Decision{Ask: true, Rule: "ask readonly"}},

		// Groups.
		{"allow destructive group", &Policy{Allow: []string{"destructive"}}, createCharge, Decision{Allowed: true, Rule: "allow destructive"}},
		{"destructive group skips non-destructive writes", &Policy{Allow: []string{"destructive"}}, tagCharge, Decision{Allowed: false, Rule: "default deny"}},
		{"deny readonly group", &Policy{Allow: []string{"*"}, Deny: []string{"readonly"}}, listRefunds, Decision{Allowed: false, Rule: "deny readonly"}},

		// The first matching rule in list order is reported.
		{"first allow reported", &Policy{Allow: []string{"list_*", "readonly"}}, listCharges, Decision{Allowed: true, Rule: "allow list_*"}},
		{"first deny reported", &Policy{Allow: []string{"*"}, Deny: []string{"*_refund", "destructive"}}, cancelRefund, Decision{Allowed: false, Rule: "deny *_refund"}},

		// Empty lists.
		{"empty policy denies everything", &Policy{}, listCharges, Decision{Allowed: false, Rule: "default deny"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.policy.Decide(tt.tool); got != tt.want {
				t.Errorf("Decide(%s) = %+v, want %+v", tt.tool.name, got, tt.want)
			}
		})
	}
}

// demo is the policy from the v0.1 demo story.
func demo() *Policy {
	return &Policy{Allow: []string{"readonly", "create_refund"}}
}

func TestParse(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		p, err := Parse([]byte("allow: [readonly, create_refund]\ndeny:\n  - cancel_*\n"))
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Allow) != 2 || p.Allow[1] != "create_refund" || len(p.Deny) != 1 || p.Deny[0] != "cancel_*" {
			t.Errorf("Parse() = %+v", p)
		}
	})
	t.Run("deny may be left out", func(t *testing.T) {
		p, err := Parse([]byte("allow: [readonly]\n"))
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Deny) != 0 {
			t.Errorf("Deny = %v, want empty", p.Deny)
		}
	})

	t.Run("an empty allow list is a lockdown", func(t *testing.T) {
		p, err := Parse([]byte("allow: []\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Decide(listCharges); got.Allowed {
			t.Errorf("Decide() = %+v, want denied", got)
		}
	})

	bad := []struct{ name, yaml string }{
		{"unknown key (typo)", "alow: [readonly]\n"},
		{"typo beside a valid key", "allow: [readonly]\ndenny: [cancel_*]\n"},
		{"no allow list", "deny: [cancel_*]\n"},
		{"empty file", ""},
		{"duplicate key", "allow: [readonly]\nallow: ['*']\n"},
		{"bad deny rule", "allow: [readonly]\ndeny: ['cancel refund']\n"},
		{"empty rule", "allow: ['']\n"},
		{"rule with a space", "allow: ['create refund']\n"},
		{"rule with a slash", "allow: ['/charges']\n"},
		{"not a list", "allow: readonly\n"},
		{"not YAML", "allow: [readonly\n"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse([]byte(tt.yaml)); err == nil {
				t.Error("Parse() succeeded, want an error")
			}
		})
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "writgate.yaml")
	if err := os.WriteFile(path, []byte("allow: [readonly]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Decide(listCharges); !got.Allowed {
		t.Errorf("loaded policy denied a readonly tool: %+v", got)
	}

	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("Load() of a missing file succeeded")
	}

	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("alow: [readonly]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), bad) {
		t.Errorf("Load() error = %v, want it to name the file", err)
	}
}

func TestDigestIdentifiesThePolicyFile(t *testing.T) {
	a, _ := Parse([]byte("allow: [readonly]\n"))
	b, _ := Parse([]byte("allow: [readonly]\n"))
	c, _ := Parse([]byte("allow: [readonly, create_refund]\n"))
	if a.Digest != b.Digest || a.Digest == c.Digest || !strings.HasPrefix(a.Digest, "sha256:") || len(a.Digest) != 71 {
		t.Errorf("digests: %q %q %q", a.Digest, b.Digest, c.Digest)
	}
	if Default().Digest != "default" {
		t.Errorf("Default().Digest = %q", Default().Digest)
	}
}

func TestASecondDocumentIsRejected(t *testing.T) {
	for _, in := range []string{
		"allow: ['*']\n---\ndeny: ['*']\n",
		"allow: ['*']\n---\nallow: []\n",
		"allow: ['*']\n---\n: : bad\n",
	} {
		if p, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), "more than one YAML document") {
			t.Errorf("%q: %+v, %v", in, p, err)
		}
	}
	if _, err := Parse([]byte("---\nallow: ['*']\n")); err != nil {
		t.Errorf("a single document with a leading --- was refused: %v", err)
	}
}

type named string

func (n named) Name() string      { return string(n) }
func (n named) ReadOnly() bool    { return true }
func (n named) Destructive() bool { return false }

func TestCheckFindsRulesThatMatchNothing(t *testing.T) {
	tools := []named{"cancel_refund", "get_charge"}
	for rules, want := range map[[2]string]string{
		{"*", "cancel_refund"}:      "",
		{"get_*", "cancel_*"}:       "",
		{"readonly", "destructive"}: "",
		{"*", "cancel_refunds"}:     `deny rule "cancel_refunds"`,
		{"*", "Cancel_refund"}:      `deny rule "Cancel_refund"`,
		{"*", "cancle_*"}:           `deny rule "cancle_*"`,
		{"read_only", "*"}:          `allow rule "read_only"`,
	} {
		err := Check(&Policy{Allow: []string{rules[0]}, Deny: []string{rules[1]}}, tools)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%v: %v, want %q", rules, err, want)
		}
	}
}

func TestParseAsk(t *testing.T) {
	p, err := Parse([]byte("allow: [readonly]\nask: [create_refund]\n"))
	if err != nil || len(p.Ask) != 1 || p.Ask[0] != "create_refund" {
		t.Fatalf("got %+v, %v", p, err)
	}
	if err := Check(p, []fakeTool{listCharges}); err == nil || !strings.Contains(err.Error(), `ask rule "create_refund"`) {
		t.Errorf("a rule that matches no tool: %v", err)
	}
	for _, bad := range []string{"allow: []\nask: [\"\"]", "allow: []\nask: [a.b]", "ask: [create_refund]", "allow: []\nasks: [create_refund]"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
