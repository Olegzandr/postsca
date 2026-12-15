package program

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/packages"
)

type InitialValue struct {
	Value constant.Value // nil for copies, aggregates, or other untracked contents
	Pos   token.Pos
}

// PassiveInitialization summarizes straight-line initialization of data in one
// package. Go's variable initialization order precedes the init bodies in
// compiler file/declaration order. Only scalar constants retain a value.
// The first unsupported initializer prevents using the summary.
func PassiveInitialization(pkg *packages.Package) (map[*types.Var]InitialValue, ast.Node) {
	changed := make(map[*types.Var]InitialValue)
	explicit := make(map[*types.Var]bool)
	info := pkg.TypesInfo
	for _, file := range pkg.Syntax {
		hasEmbed := false
		for _, comments := range file.Comments {
			for _, c := range comments.List {
				if strings.HasPrefix(c.Text, "//go:linkname") {
					return nil, c // package-local storage may actually denote another package's variable
				}
				hasEmbed = hasEmbed || strings.HasPrefix(c.Text, "//go:embed")
			}
		}
		if !hasEmbed {
			continue
		}
		// Compiler-supplied initialization is absent from InitOrder. Do
		// not rely on a zero backing store in this file even if a compiler
		// directive is separated from its declaration by a blank line.
		for _, decl := range file.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR {
				continue
			}
			for _, raw := range g.Specs {
				s := raw.(*ast.ValueSpec)
				for _, id := range s.Names {
					if v, ok := info.Defs[id].(*types.Var); ok {
						explicit[v] = true
						changed[v] = InitialValue{Pos: v.Pos()}
					}
				}
			}
		}
	}
	for _, init := range info.InitOrder {
		literal := info.Types[init.Rhs].Value
		// Loading a package variable copies its value without calling a
		// method. A field selection or dereference has different semantics.
		if literal == nil && initVariable(info, init.Rhs) == nil && !literalByteSlice(info, init.Rhs) {
			return nil, init.Rhs
		}
		for _, v := range init.Lhs {
			explicit[v] = true
			changed[v] = InitialValue{literal, init.Rhs.Pos()}
		}
	}
	for _, file := range pkg.Syntax {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != "init" {
				continue
			}
			if fn.Body == nil {
				return nil, fn
			}
			for _, stmt := range fn.Body.List {
				switch s := stmt.(type) {
				case *ast.EmptyStmt:
				case *ast.DeclStmt:
					decl, ok := s.Decl.(*ast.GenDecl)
					if !ok || decl.Tok != token.VAR {
						return nil, stmt
					}
					for _, spec := range decl.Specs {
						for _, value := range spec.(*ast.ValueSpec).Values {
							if info.Types[value].Value == nil {
								return nil, value
							}
						}
					}
				case *ast.AssignStmt:
					if len(s.Lhs) != 1 || len(s.Rhs) != 1 || (s.Tok != token.ASSIGN && s.Tok != token.DEFINE) {
						return nil, stmt
					}
					left := ast.Unparen(s.Lhs[0])
					owner := initVariable(info, left)
					if sel, ok := left.(*ast.SelectorExpr); ok {
						field := info.Selections[sel]
						// Updating a directly stored field does not traverse a
						// pointer, call a method, or mutate an embedded object.
						if field == nil || field.Kind() != types.FieldVal || field.Indirect() || len(field.Index()) != 1 {
							return nil, left
						}
						owner = initVariable(info, sel.X)
					}
					if owner == nil || owner.Pkg() != pkg.Types {
						return nil, left
					}
					if !passiveInitData(owner.Type()) || info.Types[s.Rhs[0]].Value == nil {
						if !ownsInitAppend(pkg, owner, left, s.Rhs[0], explicit) {
							return nil, s.Rhs[0]
						}
					}
					if owner.Parent() == pkg.Types.Scope() {
						value := InitialValue{Pos: s.Pos()}
						if _, ok := left.(*ast.Ident); ok {
							value.Value = info.Types[s.Rhs[0]].Value
						}
						changed[owner] = value
					}
				default:
					return nil, stmt
				}
			}
		}
	}
	return changed, nil
}

// A conversion of a constant string to []byte allocates fresh data; it
// cannot invoke a function. Do not retain the bytes as a scalar constant.
func literalByteSlice(info *types.Info, expr ast.Expr) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !info.Types[call.Fun].IsType() {
		return false
	}
	slice, ok := info.TypeOf(call).Underlying().(*types.Slice)
	value := info.Types[call.Args[0]].Value
	return ok && types.Identical(slice.Elem(), types.Typ[types.Uint8]) && value != nil && value.Kind() == constant.String
}

func initVariable(info *types.Info, e ast.Expr) *types.Var {
	var id *ast.Ident
	switch v := ast.Unparen(e).(type) {
	case *ast.Ident:
		id = v
	case *ast.SelectorExpr:
		prefix, ok := ast.Unparen(v.X).(*ast.Ident)
		if !ok {
			return nil
		}
		if _, ok := info.ObjectOf(prefix).(*types.PkgName); !ok {
			return nil
		}
		id = v.Sel
	default:
		return nil
	}
	variable, _ := info.ObjectOf(id).(*types.Var)
	return variable
}

func passiveInitData(t types.Type) bool {
	switch typ := t.Underlying().(type) {
	case *types.Basic:
		return typ.Kind() != types.UnsafePointer
	case *types.Struct:
		for i := 0; i < typ.NumFields(); i++ {
			if !passiveInitData(typ.Field(i).Type()) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func ownsInitAppend(pkg *packages.Package, dst *types.Var, left, right ast.Expr, explicit map[*types.Var]bool) bool {
	if _, id := left.(*ast.Ident); !id || dst.Parent() != pkg.Types.Scope() || explicit[dst] {
		return false
	}
	slice, ok := dst.Type().Underlying().(*types.Slice)
	call, isCall := ast.Unparen(right).(*ast.CallExpr)
	if !ok || !passiveInitData(slice.Elem()) || !isCall || len(call.Args) != 2 || call.Ellipsis.IsValid() {
		return false
	}
	builtin, ok := ast.Unparen(call.Fun).(*ast.Ident)
	info := pkg.TypesInfo
	if !ok || info.ObjectOf(builtin) != types.Universe.Lookup("append") || initVariable(info, call.Args[0]) != dst {
		return false
	}
	// The slice starts nil. Its only accepted writes append to its own
	// backing storage; no foreign or shared backing array is presumed fresh.
	return info.Types[call.Args[1]].Value != nil || initVariable(info, call.Args[1]) != nil
}
