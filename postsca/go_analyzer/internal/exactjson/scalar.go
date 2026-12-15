// Package exactjson compares decoded JSON values without converting numbers to float64.
package exactjson

import (
	"encoding/json"
	"math/big"
	"strings"
)

type Number struct{ Coefficient, Exponent string }

// ScalarKey returns a comparable key for an already decoded JSON scalar.
// The decimal exponent is normalized without expanding any power of ten.
func ScalarKey(value any) (any, bool) {
	switch n := value.(type) {
	case nil, bool, string:
		return n, true
	case json.Number:
		mantissa := n.String()
		var exponent big.Int
		if pos := strings.IndexAny(mantissa, "eE"); pos >= 0 {
			if _, ok := exponent.SetString(mantissa[pos+1:], 10); !ok {
				return nil, false
			}
			mantissa = mantissa[:pos]
		}
		mantissa, negative := strings.CutPrefix(mantissa, "-")
		whole, fraction, _ := strings.Cut(mantissa, ".")
		digits := strings.TrimLeft(whole+fraction, "0")
		if digits == "" {
			return Number{"0", "0"}, true
		}
		coefficient := strings.TrimRight(digits, "0")
		shift := len(digits) - len(coefficient) - len(fraction)
		exponent.Add(&exponent, big.NewInt(int64(shift)))
		if negative {
			coefficient = "-" + coefficient
		}
		return Number{coefficient, exponent.String()}, true
	default:
		return nil, false
	}
}

func Equal(a, b any) bool {
	if key, ok := ScalarKey(a); ok {
		other, valid := ScalarKey(b)
		return valid && key == other
	}
	switch x := a.(type) {
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i, item := range x {
			if !Equal(item, y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, item := range x {
			if other, exists := y[k]; !exists || !Equal(item, other) {
				return false
			}
		}
		return true
	}
	return false
}
