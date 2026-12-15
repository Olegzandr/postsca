// Package values represents finite Go values observed at a single program point.
package values

import (
	"fmt"
	"go/constant"
	"go/types"
	"math/big"
	"slices"
	"strconv"

	"example.org/postsca-go-analyzer/internal/protocol"
)

type Key struct{ Kind, Text string }

type Value struct {
	Kind     string
	Bool     bool
	Int      *big.Int
	String   string
	Items    []Value
	Fields   map[string]Value
	Entries  map[Key]Value
	ElemType types.Type
	KeyType  types.Type
	Evidence []protocol.Evidence
	Reason   string
}

func Unknown(why string) Value { return Value{Kind: "unknown", Reason: why} }

func FromConstant(c constant.Value) Value {
	if c != nil {
		switch c.Kind() {
		case constant.String:
			return Value{Kind: "string", String: constant.StringVal(c)}
		case constant.Bool:
			return Value{Kind: "bool", Bool: constant.BoolVal(c)}
		case constant.Int:
			if n, ok := new(big.Int).SetString(c.ExactString(), 10); ok {
				return Value{Kind: "int", Int: n}
			}
		}
	}
	return Unknown("Go expression has no modeled scalar constant")
}

// Zero builds the Go zero value. Large nested arrays and reference types that
// cannot safely be represented as concrete values stay unknown.
func Zero(t types.Type) Value {
	budget := 16384
	return zero(t, &budget)
}

func zero(t types.Type, budget *int) Value {
	*budget = *budget - 1
	if *budget < 0 || t == nil {
		return Unknown("Zero value exceeds the finite aggregate model")
	}
	switch typ := t.Underlying().(type) {
	case *types.Basic:
		switch {
		case typ.Info()&types.IsBoolean != 0:
			return Value{Kind: "bool"}
		case typ.Info()&types.IsInteger != 0:
			return Value{Kind: "int", Int: new(big.Int)}
		case typ.Info()&types.IsString != 0:
			return Value{Kind: "string"}
		}
	case *types.Struct:
		v := Value{Kind: "struct", Fields: map[string]Value{}}
		for f := range typ.Fields() {
			v.Fields[f.Name()] = zero(f.Type(), budget)
		}
		return v
	case *types.Map:
		return Value{Kind: "map", ElemType: typ.Elem(), KeyType: typ.Key()}
	case *types.Slice:
		return Value{Kind: "slice", ElemType: typ.Elem()}
	case *types.Array:
		if typ.Len() > int64(*budget) {
			return Unknown("Array exceeds the finite aggregate model")
		}
		v := Value{Kind: "array", Items: make([]Value, int(typ.Len())), ElemType: typ.Elem()}
		for i := range v.Items {
			v.Items[i] = zero(typ.Elem(), budget)
		}
		return v
	}
	return Unknown(fmt.Sprintf("Go zero value of %v is outside this property model", t))
}

// Clone implements Go assignment for the represented types. Slice items and
// map entries remain shared; struct fields and array elements are copied.
func (v Value) Clone() Value {
	switch v.Kind {
	case "array":
		items := make([]Value, len(v.Items))
		for i, e := range v.Items {
			items[i] = e.Clone()
		}
		v.Items = items
	case "struct":
		fields := make(map[string]Value, len(v.Fields))
		for k, e := range v.Fields {
			fields[k] = e.Clone()
		}
		v.Fields = fields
	}
	return v
}

func NewKey(v Value) (Key, bool) {
	switch v.Kind {
	case "string":
		return Key{v.Kind, v.String}, true
	case "bool":
		return Key{v.Kind, strconv.FormatBool(v.Bool)}, true
	case "int":
		if v.Int != nil {
			return Key{v.Kind, v.Int.String()}, true
		}
	}
	return Key{}, false
}

func (v Value) Member(name string) Value {
	if v.Kind == "unknown" {
		return v
	}
	if field, ok := v.Fields[name]; v.Kind == "struct" && ok {
		field.Evidence = slices.Concat(v.Evidence, field.Evidence)
		return field
	}
	return Unknown("No established direct Go field named " + name)
}

func (v Value) Element(k Value) Value {
	if v.Kind == "unknown" {
		return v
	}
	if k.Kind == "unknown" {
		return k
	}
	switch v.Kind {
	case "map":
		if key, ok := NewKey(k); ok {
			if found, present := v.Entries[key]; present {
				found.Evidence = slices.Concat(v.Evidence, k.Evidence, found.Evidence)
				return found
			}
			// A one-value map lookup with a known, correctly typed absent key
			// evaluates to the element type's zero value in Go.
			if v.ElemType != nil && applicableMapKey(v.KeyType, k) {
				missing := Zero(v.ElemType)
				missing.Evidence = slices.Concat(v.Evidence, k.Evidence)
				return missing
			}
		}
	case "slice", "array":
		if k.Kind == "int" && k.Int != nil && k.Int.IsInt64() {
			i := k.Int.Int64()
			if i >= 0 && i < int64(len(v.Items)) {
				found := v.Items[i]
				found.Evidence = slices.Concat(v.Evidence, k.Evidence, found.Evidence)
				return found
			}
		}
	}
	return Unknown("The selected key or index does not identify a known element")
}

func applicableMapKey(t types.Type, k Value) bool {
	if t == nil {
		return false
	}
	b, ok := t.Underlying().(*types.Basic)
	if !ok {
		return false
	}
	if k.Kind != "int" {
		return (k.Kind == "string" && b.Info()&types.IsString != 0) || (k.Kind == "bool" && b.Info()&types.IsBoolean != 0)
	}
	if b.Info()&types.IsInteger == 0 || k.Int == nil {
		return false
	}
	// Without target sizes, the portable 32-bit bound is sufficient to
	// justify lookup of an absent machine-sized integer key.
	width := 32
	switch b.Kind() {
	case types.Int8, types.Uint8:
		width = 8
	case types.Int16, types.Uint16:
		width = 16
	case types.Int64, types.Uint64:
		width = 64
	}
	if b.Info()&types.IsUnsigned != 0 {
		return k.Int.Sign() >= 0 && k.Int.BitLen() <= width
	}
	return k.Int.BitLen() < width || k.Int.Sign() < 0 && k.Int.BitLen() == width && k.Int.TrailingZeroBits() == uint(width-1)
}
