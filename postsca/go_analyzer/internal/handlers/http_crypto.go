package handlers

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"strconv"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func byteLength(v httpValue) (int64, bool) {
	switch {
	case v.allocation != nil:
		return v.allocation.length, true
	case v.kind == "nil":
		return 0, true
	case v.kind == "bytes" && v.origin == "" && v.identity:
		return int64(len(v.text)), true
	}
	return 0, false
}

func (m *httpPath) aesCipher(f *httpFrame, site *ast.CallExpr, key httpValue) httpValue {
	n, known := byteLength(key)
	valid := n == 16 || n == 24 || n == 32
	detail := fmt.Sprintf("aes.NewCipher key length %d bytes", n)
	if !known || valid {
		// In the ordinary Go backend the internal constructor only returns
		// an error for an invalid length. Other backends have their own contract.
		const public = "582ccec90f9838939c00400941e427f7c305362bd96d91528a64b68bafaf72e6"
		const internal = "3f7a470932a6f1e2bc9fa5f03be3a60f7c2edd557ec4a58ecb25fcab71b83ddc"
		_, outer := m.standardSource("crypto/aes", "NewCipher", public, "")
		_, inner := m.standardSource("crypto/internal/fips140/aes", "New", internal, "")
		backend := m.packages["crypto/internal/boring"]
		if !outer || !inner || backend == nil || backend.Types == nil {
			return m.stop(f.function, site.Pos(), "aes.NewCipher backend or implementation is unverified")
		}
		enabled, ok := backend.Types.Scope().Lookup("Enabled").(*types.Const)
		if !ok || enabled.Val().Kind() != constant.Bool || constant.BoolVal(enabled.Val()) {
			return m.stop(f.function, site.Pos(), "aes.NewCipher requires a verified backend for valid key lengths")
		}
	}
	if !known {
		if m.outcomes == nil {
			return httpValue{kind: "tuple", items: []httpValue{{kind: "unknown"}, {kind: "unknown"}}}
		}
		m.outcomes.hasCipher = true
		var replayed bool
		valid, replayed = m.outcomes.next("AES key length valid", "AES key length invalid")
		if !replayed {
			return m.stop(f.function, site.Pos(), "aes.NewCipher key length is unknown; inspect both return paths")
		}
		detail = "aes.NewCipher conditional on a length outside 16, 24 and 32 bytes"
		if valid {
			detail = "aes.NewCipher conditional on a length of 16, 24 or 32 bytes"
		}
	}
	block, err := "nil", "non_nil"
	if valid {
		block, err = "non_nil", "nil"
	}
	point := m.location(f.function, site.Lparen, detail+"; returned error is "+err)
	m.startupEvidence = append(m.startupEvidence, point)
	return httpValue{kind: "tuple", items: []httpValue{{kind: block, steps: []protocol.Evidence{point}}, {kind: err, steps: []protocol.Evidence{point}}}}
}

func isCryptoRandReader(v *types.Var) bool {
	return v.Pkg() != nil && v.Pkg().Path() == "crypto/rand" && v.Name() == "Reader" && v.Parent() == v.Pkg().Scope()
}

func (m *httpPath) randomReaderValue() httpValue {
	// Both slots are variables. A write, escaping address, or linker alias
	// anywhere in the selected packages invalidates the default-reader proof.
	var points []protocol.Evidence
	for _, spec := range []struct{ path, digest string }{
		{"crypto/rand", "7c289648d453d0bdca0f05091d00bb86c94b69637080c748ff3d3476677521ac"},
		{"crypto/internal/rand", "fff364e2098359a767f47041c9e2939ea76850424a36183adfe748c4ce5c6da3"},
	} {
		point, ok := m.standardSource(spec.path, "Reader", spec.digest, "Verified default random reader in the selected standard library")
		if !ok {
			return httpValue{kind: "unknown"}
		}
		pkg := m.packages[spec.path]
		slot, ok := pkg.Types.Scope().Lookup("Reader").(*types.Var)
		if !ok || !m.stableInitSlot(pkg, slot, nil) {
			return httpValue{kind: "unknown"}
		}
		points = append(points, point)
	}
	return httpValue{kind: "default_random_reader", steps: points}
}

func (m *httpPath) readFull(f *httpFrame, site *ast.CallExpr, reader, buf httpValue) httpValue {
	n, known := byteLength(buf)
	if !known || n != 0 {
		if reader.kind != "default_random_reader" {
			return m.stop(f.function, site.Pos(), "io.ReadFull reader is not established as the unchanged crypto/rand.Reader")
		}
		// An allocation records header facts only. Other buffer models may
		// retain input provenance in aliases that a write would invalidate.
		if buf.allocation == nil {
			return m.stop(f.function, site.Pos(), "io.ReadFull destination length or effects on aliased byte contents are unresolved")
		}
	}
	detail := "io.ReadFull on a zero-length destination returns without reading"
	if n != 0 {
		detail = fmt.Sprintf("On normal return the unchanged crypto/rand.Reader fills the %d-byte destination; byte values are unknown", n)
	}
	point := m.location(f.function, site.Lparen, detail)
	m.startupEvidence = append(m.startupEvidence, reader.steps...)
	m.startupEvidence = append(m.startupEvidence, point)
	return httpValue{kind: "tuple", items: []httpValue{{kind: "integer", text: strconv.FormatInt(n, 10)}, {kind: "nil", steps: []protocol.Evidence{point}}}}
}
