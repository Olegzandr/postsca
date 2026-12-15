package values

import (
	"encoding/json"
	"fmt"
	"go/types"
	"math/big"
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
)

// compareInteger compares a known Go integer with an integer JSON number.
// The exponent changes the decimal digit count; even a huge exponent does
// not require an allocation proportional to the numeric value.
func compareInteger(left *big.Int, number string) (int, error) {
	mantissa, exponent, _ := strings.Cut(strings.ToLower(number), "e")
	mantissa, negative := strings.CutPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return left.Sign(), nil
	}
	scale := new(big.Int)
	if exponent != "" {
		if _, ok := scale.SetString(exponent, 10); !ok {
			return 0, fmt.Errorf("Invalid integer exponent")
		}
	}
	scale.Sub(scale, big.NewInt(int64(len(fraction))))
	trimmed := strings.TrimRight(digits, "0")
	scale.Add(scale, big.NewInt(int64(len(digits)-len(trimmed))))
	if scale.Sign() < 0 {
		return 0, fmt.Errorf("Expected an integer JSON operand")
	}
	sign := 1
	if negative {
		sign = -1
	}
	if left.Sign() != sign {
		if left.Sign() < sign {
			return -1, nil
		}
		return 1, nil
	}
	actual := strings.TrimPrefix(left.String(), "-")
	length := new(big.Int).Add(scale, big.NewInt(int64(len(trimmed))))
	cmp := big.NewInt(int64(len(actual))).Cmp(length)
	if cmp == 0 {
		cmp = strings.Compare(actual, trimmed+strings.Repeat("0", len(actual)-len(trimmed)))
	}
	return sign * cmp, nil
}

func feature(v Value, name string) (Value, error) {
	if v.Kind == "unknown" {
		return v, fmt.Errorf("%s", v.Reason)
	}
	switch name {
	case "value.boolean":
		if v.Kind == "bool" {
			return v, nil
		}
	case "value.integer":
		if v.Kind == "int" {
			return v, nil
		}
	case "value.string":
		if v.Kind == "string" {
			return v, nil
		}
	case "value.length":
		var n int
		switch v.Kind {
		case "string":
			n = len(v.String)
		case "array", "slice":
			n = len(v.Items)
		case "map":
			n = len(v.Entries)
		default:
			return v, fmt.Errorf("Go len is not established for the selected type")
		}
		return Value{Kind: "int", Int: big.NewInt(int64(n))}, nil
	case "value.string_set":
		if v.Kind == "slice" || v.Kind == "array" || v.Kind == "set" {
			if v.Kind != "set" && len(v.Items) == 0 && v.ElemType != nil {
				t, ok := v.ElemType.Underlying().(*types.Basic)
				if !ok || t.Info()&types.IsString == 0 {
					return v, fmt.Errorf("The empty collection does not have a string element type")
				}
			}
			for _, e := range v.Items {
				if e.Kind != "string" {
					return v, fmt.Errorf("Not all members of the selected collection are known strings")
				}
			}
			return Value{Kind: "set", Items: v.Items}, nil
		}
	}
	return v, fmt.Errorf("Feature %s is not defined on the established %s value", name, v.Kind)
}

func Select(s *protocol.ValueSelector, args []Value, receiver Value) (Value, error) {
	if s == nil {
		return Value{}, fmt.Errorf("Missing selector")
	}
	switch s.Kind {
	case "receiver":
		return receiver, nil
	case "argument":
		if s.Index >= 0 && s.Index < len(args) {
			return args[s.Index], nil
		}
	case "member", "element":
		v, err := Select(s.Of, args, receiver)
		if err != nil {
			return Value{}, err
		}
		if s.Kind == "member" {
			return v.Member(s.Name), nil
		}
		key := scalar(s.Key)
		if s.KeyRef != nil {
			key, err = Select(s.KeyRef, args, receiver)
			if err != nil {
				return Value{}, err
			}
		}
		return v.Element(key), nil
	}
	return Value{}, fmt.Errorf("Selector %s does not identify a value at this call", s.Kind)
}

func scalar(raw any) Value {
	switch x := raw.(type) {
	case string:
		return Value{Kind: "string", String: x}
	case bool:
		return Value{Kind: "bool", Bool: x}
	case int:
		return Value{Kind: "int", Int: big.NewInt(int64(x))}
	case json.Number:
		// A Go collection key must fit in a machine integer. Classify values
		// beyond that range before expanding scientific notation.
		max := new(big.Int).Lsh(big.NewInt(1), 64)
		hi, e := compareInteger(max, x.String())
		lo, f := compareInteger(new(big.Int).Neg(max), x.String())
		if e == nil && f == nil && hi >= 0 && lo <= 0 {
			if r, ok := new(big.Rat).SetString(x.String()); ok && r.IsInt() {
				return Value{Kind: "int", Int: r.Num()}
			}
		}
	}
	return Unknown("No representable Go scalar for this literal")
}

func stringSet(v Value) map[string]bool {
	out := map[string]bool{}
	for _, e := range v.Items {
		out[e.String] = true
	}
	return out
}

func compare(v Value, op string, raw any) (bool, error) {
	if op == "matches_class" {
		if raw != "json.array_of_strings" || v.Kind != "string" {
			return false, fmt.Errorf("This class has no supported definition for the selected feature")
		}
		status := "FALSE"
		if protocol.ClassMember(v.String) {
			status = "TRUE"
		}
		return MatchClass("json.array_of_strings", "actual", ClassObservation{"json.array_of_strings", "actual", status, "Known JSON text checked against its full array and string-entry criteria"})
	}
	if op == "in" {
		items, ok := raw.([]any)
		if !ok {
			return false, fmt.Errorf("Expected a list operand")
		}
		for _, x := range items {
			hit, e := compare(v, "eq", x)
			if e != nil || hit {
				return hit, e
			}
		}
		return false, nil
	}
	var cmp int
	if v.Kind == "set" {
		right := map[string]bool{}
		switch operand := raw.(type) {
		case Value:
			if operand.Kind != "set" {
				return false, fmt.Errorf("Right feature is not a string set")
			}
			right = stringSet(operand)
		case []any:
			for _, item := range operand {
				s, ok := item.(string)
				if !ok {
					return false, fmt.Errorf("Expected a string set literal")
				}
				right[s] = true
			}
		default:
			return false, fmt.Errorf("Expected a string set operand")
		}
		left := stringSet(v)
		all, anyMatch := true, false
		for s := range right {
			all = all && left[s]
			anyMatch = anyMatch || left[s]
		}
		switch op {
		case "contains_all":
			return all, nil
		case "contains_any":
			return anyMatch, nil
		case "eq":
			return all && len(left) == len(right), nil
		case "ne":
			return !all || len(left) != len(right), nil
		}
		return false, fmt.Errorf("Unsupported string set operator %s", op)
	}
	right, ok := raw.(Value)
	if !ok {
		if n, isNum := raw.(json.Number); isNum && v.Kind == "int" {
			c, e := compareInteger(v.Int, n.String())
			if e != nil {
				return false, e
			}
			return ordering(op, c)
		}
		right = scalar(raw)
	}
	if v.Kind != right.Kind {
		return false, fmt.Errorf("The operand and the established feature have different types")
	}
	switch v.Kind {
	case "string":
		cmp = strings.Compare(v.String, right.String)
	case "int":
		cmp = v.Int.Cmp(right.Int)
	case "bool":
		if v.Bool != right.Bool {
			cmp = 1
		}
	default:
		return false, fmt.Errorf("Unsupported feature result type %s", v.Kind)
	}
	return ordering(op, cmp)
}

func ordering(op string, cmp int) (bool, error) {
	switch op {
	case "eq":
		return cmp == 0, nil
	case "ne":
		return cmp != 0, nil
	case "lt":
		return cmp < 0, nil
	case "le":
		return cmp <= 0, nil
	case "gt":
		return cmp > 0, nil
	case "ge":
		return cmp >= 0, nil
	}
	return false, fmt.Errorf("Unsupported comparison %s", op)
}

// CompareLiteral also accepts known finite configuration values independently
// of the representation that collected the value from a particular Go API.
func CompareLiteral(name, operator string, actual Value, literal any) (bool, error) {
	v, err := feature(actual, name)
	if err != nil {
		return false, err
	}
	// Permit typed native string slices as well as decoded JSON arrays.
	if ss, ok := literal.([]string); ok {
		items := make([]any, len(ss))
		for i, s := range ss {
			items[i] = s
		}
		literal = items
	}
	return compare(v, operator, literal)
}

func Compare(p *protocol.PropertyCheck, args []Value, receiver Value) (bool, error) {
	actual, err := Select(p.Subject, args, receiver)
	if err != nil {
		return false, err
	}
	if p.Expected == nil {
		return CompareLiteral(p.Feature, p.Operator, actual, p.Literal)
	}
	right, err := Select(p.Expected, args, receiver)
	if err != nil {
		return false, err
	}
	return CompareFeatures(actual, p.Feature, p.Operator, right, p.ExpectedFeature)
}

// PropertyOperands records the observed values at the same abstraction as the
// comparison. Static settings can disagree even when both comparisons are false.
func PropertyOperands(p *protocol.PropertyCheck, args []Value, receiver Value) (left, right Value, err error) {
	left, err = Select(p.Subject, args, receiver)
	if err != nil {
		return
	}
	left, err = feature(left, p.Feature)
	if err != nil || p.Expected == nil {
		return
	}
	right, err = Select(p.Expected, args, receiver)
	if err == nil {
		right, err = feature(right, p.ExpectedFeature)
	}
	return
}

func EqualFeatures(left, right Value) bool {
	if left.Kind == "" && right.Kind == "" {
		return true // The operand was fixed by the profile.
	}
	equal, err := compare(left, "eq", right)
	return err == nil && equal
}

// CompareFeatures applies the same catalog semantics to two established values,
// including values obtained from the target configuration instead of Go code.
func CompareFeatures(actual Value, name, op string, other Value, otherName string) (bool, error) {
	right, err := feature(other, otherName)
	if err != nil {
		return false, err
	}
	left, err := feature(actual, name)
	if err != nil {
		return false, err
	}
	return compare(left, op, right)
}
