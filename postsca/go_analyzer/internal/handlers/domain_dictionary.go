package handlers

import (
	"encoding/binary"
	"go/ast"
	"go/constant"
	"go/types"
	"math"
	"slices"

	"golang.org/x/tools/go/types/typeutil"
)

func (s domainProgram) dictionaryPath(call *ast.CallExpr, locals map[types.Object]domainLocal, discarded bool) (DomainPath, bool) {
	const module = "github.com/klauspost/compress"
	const pkg = module + "/s2"
	fn := typeutil.StaticCallee(s.main.pkg.TypesInfo, call)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != pkg {
		return DomainPath{}, false
	}
	op := domainBinding(module, pkg, "NewDict")
	constructor := call
	encoding := false
	if fn.Name() != "NewDict" {
		if !slices.Contains([]string{"Encode", "EncodeBetter", "EncodeBest"}, fn.Name()) || fn.Signature().Recv() == nil ||
			types.TypeString(fn.Signature().Recv().Type(), nil) != "*"+pkg+".Dict" {
			return DomainPath{}, false
		}
		site, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok || s.main.pkg.TypesInfo.Selections[site] == nil || s.main.pkg.TypesInfo.Selections[site].Kind() != types.MethodVal {
			return DomainPath{}, false
		}
		local, ok := s.localValue(site.X, locals)
		if !ok || local.value == nil {
			return DomainPath{}, false
		}
		constructor, ok = ast.Unparen(local.value).(*ast.CallExpr)
		if !ok || !domainCallee(s.main.pkg, constructor, pkg, "NewDict") {
			return DomainPath{}, false
		}
		encoding = true
	}
	if len(constructor.Args) != 1 {
		return DomainPath{}, false
	}
	receipt, ok := s.audited(op, "3e5aac8f1a171bea5125b19af9c334dde419f66cf2dd8a925aa0be993af92d2b",
		"Selected dictionary constructor decodes the initial index and returns the result without retaining it")
	if !ok {
		return DomainPath{}, false
	}
	facts := map[string]any{}
	data, known := s.constantBytes(constructor.Args[0], locals)
	constructed := false
	if known {
		facts["compression.dictionary.input_externally_controlled"] = false
		if repeat, consumed := binary.Uvarint(data); consumed > 0 && len(data)-consumed >= 16 && len(data)-consumed <= 65536 {
			facts["compression.dictionary.repeat_index_fits_int64"] = repeat <= math.MaxInt64
			constructed = repeat <= uint64(len(data)-consumed)
		}
	}
	if encoding && constructed {
		facts["compression.dictionary.encoding_uses_result"] = true
	} else if !encoding && discarded {
		facts["compression.dictionary.encoding_uses_result"] = false
	}
	if len(facts) == 0 {
		return DomainPath{}, false
	}
	path, ok := s.makeLocalPath("s2-typed-dictionary-object", []string{"compression.dictionary_result"}, op, facts,
		constructor, call.Lparen)
	path.Evidence = append(path.Evidence, receipt)
	return path, ok
}

func (s domainProgram) constantBytes(expression ast.Expr, locals map[types.Object]domainLocal) ([]byte, bool) {
	local, known := s.localValue(expression, locals)
	if !known || local.value == nil || !types.Identical(local.typed, types.NewSlice(types.Typ[types.Byte])) {
		return nil, false
	}
	switch value := ast.Unparen(local.value).(type) {
	case *ast.CallExpr:
		if len(value.Args) == 1 && s.main.pkg.TypesInfo.Types[value.Fun].IsType() {
			text, ok := s.stringValue(value.Args[0])
			return []byte(text), ok
		}
	case *ast.CompositeLit:
		data := make([]byte, 0, len(value.Elts))
		for _, elt := range value.Elts {
			v := s.main.pkg.TypesInfo.Types[elt].Value
			if v == nil {
				return nil, false
			}
			n, valid := constant.Uint64Val(v)
			if !valid || n > math.MaxUint8 {
				return nil, false
			}
			data = append(data, byte(n))
		}
		return data, true
	}
	return nil, false
}
