package values

import (
	"fmt"
	"go/types"
	"math/big"
	"slices"
)

func stringType(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

func byteSliceType(t types.Type) bool {
	s, ok := t.Underlying().(*types.Slice)
	return ok && types.Identical(s.Elem(), types.Typ[types.Uint8])
}

// ConvertText implements the value copy for Go string/[]byte conversions.
// No decoding or Unicode normalization takes place. Unknown input stays unknown.
func ConvertText(src, dst types.Type, v Value) (Value, bool) {
	toBytes := stringType(src) && byteSliceType(dst)
	toString := byteSliceType(src) && stringType(dst)
	if !toBytes && !toString {
		return Value{}, false
	}
	if v.Kind == "unknown" {
		return v, true
	}
	// Match the finite aggregate budget used by Zero.
	const limit = 16384
	if toBytes && v.Kind == "string" && len(v.String) <= limit {
		items := make([]Value, len(v.String))
		for i := range items {
			items[i] = Value{Kind: "int", Int: big.NewInt(int64(v.String[i]))}
		}
		return Value{Kind: "slice", ElemType: types.Typ[types.Uint8], Items: items, Evidence: v.Evidence}, true
	}
	if toString && v.Kind == "slice" && len(v.Items) <= limit {
		buf := make([]byte, len(v.Items))
		proof := slices.Clone(v.Evidence)
		for i, item := range v.Items {
			proof = append(proof, item.Evidence...)
			if item.Kind != "int" || item.Int == nil || !item.Int.IsUint64() || item.Int.Uint64() > 255 {
				u := Unknown(fmt.Sprintf("Byte at index %d is not established at conversion", i))
				u.Evidence = proof
				return u, true
			}
			buf[i] = byte(item.Int.Uint64())
		}
		return Value{Kind: "string", String: string(buf), Evidence: proof}, true
	}
	u := Unknown("The conversion requires an established value within the finite byte model")
	u.Evidence = v.Evidence
	return u, true
}
