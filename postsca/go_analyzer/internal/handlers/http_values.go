package handlers

// Byte/control domains, invocation identity, and initialization/copy guards.
import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"go/ast"
	"go/token"
	"go/types"
	"golang.org/x/tools/go/packages"
)

func isHTTPTextType(t types.Type) bool {
	if t == nil {
		return false
	}
	if b, ok := t.Underlying().(*types.Basic); ok {
		return b.Kind() == types.String
	}
	if s, ok := t.Underlying().(*types.Slice); ok {
		b, ok := s.Elem().Underlying().(*types.Basic)
		return ok && b.Kind() == types.Uint8
	}
	return false
}

func (m *httpPath) inputModel() string {
	for _, a := range m.hit.arguments {
		if protocol.IsHTTPQuerySource(a.origin) {
			return "http-request-input/1"
		}
	}
	return "http-admitted-body/1"
}
func (m *httpPath) proof(target int, chain []int) *protocol.HTTPPathProof {
	return &protocol.HTTPPathProof{Model: m.inputModel(), PathID: m.pathID(), Scope: m.hit.scope, TargetEvidence: target, ChainEvidence: chain}
}

func (m *httpPath) pathID() string {
	type argument struct {
		Kind, Text, Origin string
		Identity           bool
		Suffix             string `json:"Suffix,omitempty"`
	}
	args := []argument{}
	for _, a := range m.hit.arguments {
		args = append(args, argument{a.kind, a.text, a.origin, a.identity, a.suffix})
	}
	data, _ := json.Marshal(struct {
		Chain     []protocol.Evidence
		Arguments []argument
		Scope     string
	}{m.hit.chain, args, m.hit.scope})
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func importsHTTP(pkg *packages.Package, memo map[string]bool) bool {
	if pkg == nil {
		return false
	}
	if pkg.PkgPath == "net/http" {
		return true
	}
	if result, ok := memo[pkg.PkgPath]; ok {
		return result
	}
	memo[pkg.PkgPath] = false
	for _, dep := range pkg.Imports {
		if importsHTTP(dep, memo) {
			memo[pkg.PkgPath] = true
			return true
		}
	}
	return false
}

func httpInitializerEffects(pkg *packages.Package) bool {
	// A true result taints DefaultServeMux even if the import is blank.
	// Empty init functions, methods named init, and proven passive stores
	// cannot register a handler.
	if pkg.TypesInfo == nil || len(pkg.Syntax) == 0 {
		return true
	}
	for _, file := range pkg.Syntax {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "init" &&
				(fn.Body == nil || len(fn.Body.List) != 0) {
				_, unsupported := program.PassiveInitialization(pkg)
				return unsupported != nil
			}
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				for _, value := range spec.(*ast.ValueSpec).Values {
					calls := false
					ast.Inspect(value, func(n ast.Node) bool {
						if _, ok := n.(*ast.FuncLit); ok {
							return false
						}
						if call, ok := n.(*ast.CallExpr); ok && !pkg.TypesInfo.Types[call.Fun].IsType() {
							calls = true
						}
						return true
					})
					if calls {
						return true
					}
				}
			}
		}
	}
	return false
}

// Nil interfaces have known equality semantics. Concrete typed nils are
// deliberately withheld until a dynamic-type-aware interface domain exists.
func httpTypedValue(v httpValue, t types.Type) httpValue {
	if v.kind == "function" && t != nil {
		if _, functionType := t.Underlying().(*types.Signature); functionType {
			// Assignments, parameters, conversions and declared return values
			// can change a function's named type. Interface boxing preserves
			// its existing dynamic type rather than inventing HandlerFunc.
			v.handlerFunc = isHTTPNamedType(t, "HandlerFunc")
		}
	}
	if v.kind == "nil" && t != nil {
		if _, ok := t.Underlying().(*types.Interface); !ok {
			return httpValue{kind: "unknown"}
		}
	}
	return v
}

// The HTTP routing model mutates ServeMux state. Copies of structs containing
// a mux must not be modeled as pointer aliases. Keep such copies unsupported.
func containsHTTPMuxValue(t types.Type, seen map[types.Type]bool) bool {
	if t == nil || seen[t] {
		return false
	}
	seen[t] = true
	if types.TypeString(types.Unalias(t), func(p *types.Package) string { return p.Path() }) == "net/http.ServeMux" {
		return true
	}
	switch x := t.Underlying().(type) {
	case *types.Struct:
		for i := 0; i < x.NumFields(); i++ {
			if containsHTTPMuxValue(x.Field(i).Type(), seen) {
				return true
			}
		}
	case *types.Array:
		return containsHTTPMuxValue(x.Elem(), seen)
	case *types.Tuple:
		for i := 0; i < x.Len(); i++ {
			if containsHTTPMuxValue(x.At(i).Type(), seen) {
				return true
			}
		}
	}
	return false
}

func (m *httpPath) valueExpression(f *httpFrame, e ast.Expr) httpValue {
	if containsHTTPMuxValue(f.function.pkg.TypesInfo.TypeOf(e), map[types.Type]bool{}) {
		if _, fresh := ast.Unparen(e).(*ast.CompositeLit); !fresh {
			return m.stop(f.function, e.Pos(), "Copying a value containing a ServeMux is outside the verified routing fragment")
		}
	}
	v := m.expression(f, e)
	t := f.function.pkg.TypesInfo.TypeOf(e)
	if t != nil {
		v = m.copyStructValue(v, t)
		if _, iface := t.Underlying().(*types.Interface); !iface {
			v.dynamicType = t
		}
	}
	return v
}
