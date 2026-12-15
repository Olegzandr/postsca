package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"unicode"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

type hostProjection struct {
	Kind      string              `json:"kind"`
	Delimiter int64               `json:"delimiter_byte"`
	Evidence  []protocol.Evidence `json:"evidence"`
	Success   *hostSuffixPath     `json:"nonempty_fields_path,omitempty"`
}

// For two nonempty fields, the producer returns the unchanged suffix and a
// nil error. Consumer identifies the call reached with that particular slot.
type hostSuffixPath struct {
	ErrorIndex int               `json:"error_index"`
	Return     protocol.Evidence `json:"return_site"`
	Consumer   protocol.Evidence `json:"consumer_site"`
}

// Prove a relation between one parameter and one named result, including
// early empty returns. Other return slots and a same-named local do not count.
// This does not establish which addresses an upstream parser accepts.
func returnedHostSuffix(s *program.Session, pkg *packages.Package, callee *types.Func, index int) *hostProjection {
	sig := callee.Signature()
	if sig.Recv() != nil || sig.Params().Len() != 1 || index >= sig.Results().Len() || !ordinaryGoBody(pkg, callee) {
		return nil
	}
	source, result := sig.Params().At(0), sig.Results().At(index)
	if result.Name() == "" || source.Type() != types.Typ[types.String] || result.Type() != source.Type() {
		return nil
	}
	var fn propertyFunction
	for _, file := range pkg.Syntax {
		for _, d := range file.Decls {
			if decl, ok := d.(*ast.FuncDecl); ok && pkg.TypesInfo.Defs[decl.Name] == callee {
				fn = propertyFunction{pkg, callee, decl}
			}
		}
	}
	if fn.decl == nil || fn.decl.Body == nil {
		return nil
	}
	info := pkg.TypesInfo
	object := func(e ast.Expr) types.Object {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok {
			return info.ObjectOf(id)
		}
		return nil
	}
	var cursor types.Object
	var search, cut *ast.AssignStmt
	var delimiter int64
	for _, stmt := range fn.decl.Body.List {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			continue
		}
		if c, ok := ast.Unparen(a.Rhs[0]).(*ast.CallExpr); ok && a.Tok == token.DEFINE && len(c.Args) == 2 &&
			domainCallee(pkg, c, "strings", "LastIndexByte") && object(c.Args[0]) == source {
			id, ok := a.Lhs[0].(*ast.Ident)
			v := info.Types[c.Args[1]].Value
			if !ok || search != nil || v == nil || v.Kind() != constant.Int {
				return nil
			}
			del, fits := constant.Int64Val(v)
			if !fits || del < 0 || del > 255 {
				return nil
			}
			search, cursor, delimiter = a, info.Defs[id], del
		}
		if object(a.Lhs[0]) != result {
			continue
		}
		slice, ok := ast.Unparen(a.Rhs[0]).(*ast.SliceExpr)
		if cursor == nil || cut != nil || a.Tok != token.ASSIGN || !ok || object(slice.X) != source || slice.High != nil || slice.Slice3 {
			return nil
		}
		add, ok := ast.Unparen(slice.Low).(*ast.BinaryExpr)
		if !ok || add.Op != token.ADD || object(add.X) != cursor {
			return nil
		}
		v := info.Types[add.Y].Value
		if v == nil || v.Kind() != constant.Int || !constant.Compare(v, token.EQL, constant.MakeInt64(1)) {
			return nil
		}
		cut = a
	}
	if cut == nil {
		return nil
	}
	closed := true
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		if !closed {
			return false
		}
		switch v := n.(type) {
		case *ast.DeferStmt, *ast.GoStmt, *ast.FuncLit, *ast.BranchStmt, *ast.RangeStmt, *ast.ForStmt:
			closed = false
		case *ast.UnaryExpr:
			closed = v.Op != token.AND
		case *ast.IncDecStmt:
			closed = object(v.X) != cursor
		case *ast.AssignStmt:
			if v != search && v != cut {
				for _, lhs := range v.Lhs {
					o := object(lhs)
					closed = closed && o != result && o != source && o != cursor
				}
			}
		case *ast.ReturnStmt:
			if len(v.Results) != 0 && (len(v.Results) != sig.Results().Len() || object(v.Results[index]) != result) {
				if len(v.Results) != sig.Results().Len() {
					closed = false
				} else {
					lit := info.Types[v.Results[index]].Value
					closed = lit != nil && lit.Kind() == constant.String && constant.StringVal(lit) == ""
				}
			}
		}
		return closed
	})
	if !closed {
		return nil
	}
	a, ok1 := hostPoint(s, fn, search.Pos(), "Index of the last delimiter in the unchanged parameter")
	b, ok2 := hostPoint(s, fn, cut.Pos(), "Every nonempty value returned in this slot is the suffix selected using that index")
	if !ok1 || !ok2 {
		return nil
	}
	p := &hostProjection{Kind: "suffix_after_last_byte_or_empty", Delimiter: delimiter, Evidence: []protocol.Evidence{a, b}}
	p.Success = successfulHostSuffix(s, fn, source, result, cursor, search, cut, byte(delimiter))
	return p
}

// Interpret the straight-line path for a string with nonempty fields on both
// sides of the last separator. An additional guard or side effect stops proof.
func successfulHostSuffix(s *program.Session, fn propertyFunction, source, result, cursor types.Object, search, cut *ast.AssignStmt, sep byte) *hostSuffixPath {
	info, results := fn.pkg.TypesInfo, fn.fn.Signature().Results()
	errorIndex := -1
	for i := 0; i < results.Len(); i++ {
		if types.Identical(results.At(i).Type(), types.Universe.Lookup("error").Type()) {
			if errorIndex >= 0 {
				return nil
			}
			errorIndex = i
		}
	}
	if errorIndex < 0 {
		return nil
	}
	var prefix, suffix, found types.Object
	body := fn.decl.Body.List
	for i, stmt := range body {
		switch st := stmt.(type) {
		case *ast.AssignStmt:
			switch st {
			case search:
				found = cursor
			case cut:
				if found == nil {
					return nil
				}
				suffix = result
			default:
				if prefix != nil || found == nil || len(st.Lhs) != 1 || len(st.Rhs) != 1 || (st.Tok != token.ASSIGN && st.Tok != token.DEFINE) {
					return nil
				}
				slice, ok := ast.Unparen(st.Rhs[0]).(*ast.SliceExpr)
				if !ok || slice.Low != nil || slice.Slice3 || hostIdent(info, slice.X) != source || hostIdent(info, slice.High) != found {
					return nil
				}
				prefix = hostIdent(info, st.Lhs[0])
				if prefix == nil || prefix == source || prefix == result || prefix.Pos() < fn.decl.Pos() || prefix.Pos() >= fn.decl.End() {
					return nil
				}
			}
		case *ast.IfStmt:
			if !hostRejects(st) || !missesNonemptyFields(fn, st.Cond, source, found, prefix, suffix, sep) {
				return nil
			}
		case *ast.ReturnStmt:
			if suffix == nil || i+1 != len(body) {
				return nil
			}
			if len(st.Results) != 0 {
				if len(st.Results) != results.Len() {
					return nil
				}
				for j, expr := range st.Results {
					obj := hostIdent(info, expr)
					if obj != results.At(j) && !(j == errorIndex && obj == types.Universe.Lookup("nil")) {
						return nil
					}
				}
			}
			ret, ok := hostPoint(s, fn, st.Pos(), "For nonempty fields this return yields the unchanged suffix and a nil error")
			if ok {
				return &hostSuffixPath{ErrorIndex: errorIndex, Return: ret}
			}
		default:
			return nil
		}
	}
	return nil
}

func missesNonemptyFields(fn propertyFunction, expr ast.Expr, source, cursor, prefix, suffix types.Object, sep byte) bool {
	info := fn.pkg.TypesInfo
	if hostEmptyTest(info, expr, source) || hostEmptyTest(info, expr, prefix) || hostEmptyTest(info, expr, suffix) {
		return true
	}
	if test, ok := ast.Unparen(expr).(*ast.BinaryExpr); ok && cursor != nil && hostIdent(info, test.X) == cursor {
		v := info.Types[test.Y].Value
		// The last separator follows a nonempty prefix, so its index is positive.
		return v != nil && v.Kind() == constant.Int && constant.Sign(v) <= 0 &&
			(test.Op == token.EQL || test.Op == token.LSS || test.Op == token.LEQ)
	}
	c, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || sep >= 128 || unicode.SimpleFold(rune(sep)) != rune(sep) || !domainCallee(fn.pkg, c, "strings", "EqualFold") ||
		len(c.Args) != 2 || hostIdent(info, c.Args[0]) != source {
		return false
	}
	literal, ok := hostConstant(info, c.Args[1])
	return ok && strings.IndexByte(literal, sep) < 0
}

func hostStatementCall(stmt ast.Stmt) *ast.CallExpr {
	var expr ast.Expr
	switch st := stmt.(type) {
	case *ast.AssignStmt:
		for _, lhs := range st.Lhs {
			if _, ok := lhs.(*ast.Ident); !ok {
				return nil
			}
		}
		if len(st.Rhs) == 1 {
			expr = st.Rhs[0]
		}
	case *ast.ReturnStmt:
		if len(st.Results) == 1 {
			expr = st.Results[0]
		}
	case *ast.ExprStmt:
		expr = st.X
	}
	call, _ := ast.Unparen(expr).(*ast.CallExpr)
	return call
}

func bindHostSuffix(s *program.Session, fn propertyFunction, producer *ast.AssignStmt, source types.Object, target *ast.CallExpr, path *hostSuffixPath) bool {
	if path == nil || path.ErrorIndex >= len(producer.Lhs) {
		return false
	}
	info := fn.pkg.TypesInfo
	var errSlot types.Object
	assigned := false
	for _, stmt := range fn.decl.Body.List {
		if stmt == producer {
			assigned = true
			errSlot = hostIdent(info, producer.Lhs[path.ErrorIndex])
			continue
		}
		if assigned && hostStatementCall(stmt) == target {
			point, ok := hostPoint(s, fn, target.Lparen, "The same suffix reaches this call on the producer's successful return")
			path.Consumer = point
			return ok
		}
		guard, ok := stmt.(*ast.IfStmt)
		if !ok || !hostRejects(guard) {
			return false
		}
		if hostEmptyTest(info, guard.Cond, source) {
			continue
		}
		test, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
		if !ok || errSlot == nil || test.Op != token.NEQ || hostIdent(info, test.X) != errSlot || hostIdent(info, test.Y) != types.Universe.Lookup("nil") {
			return false
		}
	}
	return false
}

// Transport a previously established entry value through the local summary.
// A local projection, by itself, cannot select the producer's input.
func projectedHostEntry(s *program.Session, fn propertyFunction, values map[types.Object]hostEntryValue, targets map[*types.Func][3]string, previous []protocol.Evidence) (*ast.CallExpr, hostEntry) {
	if len(values) == 0 {
		return nil, hostEntry{}
	}
	for _, stmt := range fn.decl.Body.List {
		call := hostStatementCall(stmt)
		if call == nil || len(call.Args) != 1 {
			continue
		}
		op := targets[typeutil.StaticCallee(fn.pkg.TypesInfo, call)]
		if !hostConversion(op) {
			continue
		}
		input := describeHostInput(s, fn.pkg, fn.decl, call, nil)
		if input == nil || input.Parameter == nil || input.Projection == nil || input.Projection.Success == nil {
			continue
		}
		value := values[fn.fn.Signature().Params().At(*input.Parameter)]
		p := input.Projection
		sep := byte(p.Delimiter)
		switch {
		case value.Text != "":
			at := strings.LastIndexByte(value.Text, sep)
			if at <= 0 || at+1 == len(value.Text) {
				continue
			}
			value.Text = value.Text[at+1:]
		case value.ArgIndex > 0 && value.Class == "" && sep >= ' ' && sep <= '~' &&
			!strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-", rune(sep)):
			// A process argument can contain this separator and any lower-case
			// DNS label as its suffix. An already narrowed argument cannot.
			value.Class = "ascii_ldh_label"
		default:
			continue
		}
		points := slices.Concat(previous, input.Evidence[1:], p.Evidence, []protocol.Evidence{p.Success.Return, p.Success.Consumer})
		return call, hostEntry{hostEntryValue: value, Evidence: points, caller: fn, op: op}
	}
	return nil, hostEntry{}
}
