// Package decimal compares numbers by the text they are written in, so
// every digit counts and a huge exponent costs nothing.
package decimal

import (
	"math/big"
	"strings"
)

// Canonical writes a decimal number, such as a JSON one, as its digits and
// a power of ten: "1250.0", "1.25e3" and "1250" are all "125e1". Text that
// is no number gives an undefined result.
func Canonical(s string) string {
	digits, exp, _ := strings.Cut(strings.ToLower(s), "e")
	sign := ""
	if strings.HasPrefix(digits, "-") {
		sign = "-"
	}
	digits = strings.TrimLeft(digits, "+-")
	whole, frac, _ := strings.Cut(digits, ".")
	power := new(big.Int)
	if exp != "" {
		if len(exp) > 1000 {
			return s // no two sensible numbers get here
		}
		power.SetString(strings.TrimPrefix(exp, "+"), 10)
	}
	digits = strings.TrimLeft(whole+frac, "0")
	if digits == "" {
		return "0"
	}
	short := strings.TrimRight(digits, "0")
	power.Add(power, big.NewInt(int64(len(digits)-len(short)-len(frac))))
	return sign + short + "e" + power.String()
}

// maxZeros is the most zeros Plain adds.
const maxZeros = 40

// Plain writes a whole number without a point or an exponent. ok is false
// for a fraction, and for a number with very many zeros.
func Plain(s string) (plain string, ok bool) {
	digits, exp, _ := strings.Cut(Canonical(s), "e")
	if exp == "" {
		return digits, digits == "0"
	}
	power, ok := new(big.Int).SetString(exp, 10)
	if !ok || power.Sign() < 0 || power.Cmp(big.NewInt(maxZeros)) > 0 {
		return "", false
	}
	return digits + strings.Repeat("0", int(power.Int64())), true
}
