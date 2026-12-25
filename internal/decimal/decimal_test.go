package decimal

import (
	"strings"
	"testing"
)

func TestCanonical(t *testing.T) {
	for _, same := range [][]string{
		{"1250", "1250.0", "1.25e3", "125000E-2", "+1250", "01250.00"},
		{"0.5", ".5", "5e-1", "0.50"},
		{"0", "-0.0", "0e99"},
		{"-1", "-1.0"},
	} {
		for _, s := range same {
			if Canonical(s) != Canonical(same[0]) {
				t.Errorf("%s = %s, %s = %s", s, Canonical(s), same[0], Canonical(same[0]))
			}
		}
	}
	for _, other := range []string{"1251", "-1250", "125", "1250.0000000000000000001", "1e999999999", "1e-9000000", "1e" + strings.Repeat("9", 5000)} {
		if Canonical(other) == Canonical("1250") {
			t.Errorf("%.40s is 1250", other)
		}
	}
}

func TestPlain(t *testing.T) {
	for in, want := range map[string]string{"4111111111111111.0": "4111111111111111", "4.111e15": "4111000000000000", "1.5": "", "1e41": "", "0.0": "0", "-20": "-20"} {
		if got, ok := Plain(in); got != want || ok != (want != "") {
			t.Errorf("Plain(%s) = %q, %v", in, got, ok)
		}
	}
}
