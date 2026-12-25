package secret

import (
	"strings"
	"testing"
	"time"
)

func TestScrubFindsEveryForm(t *testing.T) {
	const s = `p@ss/w"rd 1&`
	for name, in := range map[string]string{
		"as it is":          `x p@ss/w"rd 1& y`,
		"query":             `x p%40ss%2Fw%22rd+1%26 y`,
		"query, lower case": `x p%40ss%2fw%22rd+1%26 y`,
		"query, %20":        `x p%40ss%2Fw%22rd%201%26 y`,
		"path":              `x p@ss%2Fw%22rd%201& y`,
		"JSON":              `x p@ss/w\"rd 1& y`,
		"JSON, escaped &":   `x p@ss/w\"rd 1\u0026 y`,
		"JSON, escaped / ":  `x p@ss\/w\"rd 1& y`,
		"JSON in JSON":      `x p@ss/w\\\"rd 1\\u0026 y`,
		"and once more":     `x p@ss\\\\/w\\\\\\\"rd 1\\\\u0026 y`,
		"twice, two ways":   `x p@ss/w"rd 1&p%40ss%2Fw%22rd+1%26 y`,
	} {
		want := "x [X] y"
		if name == "twice, two ways" {
			want = "x [X][X] y"
		}
		if got := Scrub(in, s, "[X]"); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestScrubLeavesShortValues(t *testing.T) {
	if got := Scrub("k 123 k", "123", "[X]"); got != "k 123 k" {
		t.Errorf("got %q", got)
	}
}

func TestASetFindsTheLongest(t *testing.T) {
	long := strings.Repeat("ab", 100)
	var s Set
	for _, v := range []string{"secret-1", "secret-12", "\u00e9\U0001f600-secret", `back\slash-1`, long, long + "c", "short"} {
		s.Add(v)
	}
	for in, want := range map[string]string{
		"secret-12, secret-1, secret-": "X, X, secret-",
		"secret-13":                    "X3",
		`\u00e9\ud83d\ude00-secret`:    "X",
		`\\u00e9\\ud83d\\ude00-secret`: "X",
		"%C3%A9%F0%9F%98%80-secret":    "X",
		`back\\slash-1 back\slash-1`:   "X X",
		long + "c" + long + "b":        "XXb",
		long[:199]:                     long[:199],
		"short":                        "short",
	} {
		if got := s.Scrub(in, "X"); got != want {
			t.Errorf("%.60s: got %.60s, want %s", in, got, want)
		}
	}
}

func TestALongRowOfBackslashesIsQuick(t *testing.T) {
	const s = "secret-value"
	text := strings.Repeat(`\`, 1_000_000)
	start := time.Now()
	if got := Scrub(text+s+text, s, "[X]"); !strings.Contains(got, "[X]") || strings.Contains(got, s) {
		t.Error("the secret after the row was not found")
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("it took %s", took)
	}
	if got := Scrub(text+`u0073ecret-value`, s, "[X]"); strings.Contains(got, "ecret-value") {
		t.Error("the escaped secret after the row was not found")
	}
}
