package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

type smtpSources struct {
	session *types.Interface
	rules   map[string]hostLocalRule
	server  *types.Func
	grammar []protocol.Evidence
}

// Inspect the code actually selected for the public SMTP Session API, including
// a Go module replacement. A callback name or a dependency version alone is
// insufficient. The result is a bound on the parsed address, not on all paths
// through the application's configuration or session state.
func smtpInputSources(s *program.Session, pkg *packages.Package) smtpSources {
	var out smtpSources
	if pkg == nil || pkg.IllTyped || pkg.TypesInfo == nil || pkg.Types == nil {
		return out
	}
	obj := pkg.Types.Scope().Lookup("Session")
	if obj == nil {
		return out
	}
	out.session, _ = obj.Type().Underlying().(*types.Interface)
	if out.session == nil {
		return out
	}
	defs := map[*types.Func]propertyFunction{}
	var mailbox propertyFunction
	for _, file := range pkg.Syntax {
		for _, d := range file.Decls {
			decl, ok := d.(*ast.FuncDecl)
			if !ok || decl.Body == nil {
				continue
			}
			fn, ok := pkg.TypesInfo.Defs[decl.Name].(*types.Func)
			if !ok {
				continue
			}
			defs[fn] = propertyFunction{pkg, fn, decl}
			if fn.Name() == "parseMailbox" && fn.Signature().Recv() != nil {
				if mailbox.fn != nil {
					return smtpSources{}
				}
				mailbox = defs[fn]
			}
		}
	}
	if mailbox.fn == nil {
		return out
	}
	out.server, _ = pkg.Types.Scope().Lookup("NewServer").(*types.Func)
	stops, lexical := mailboxDomainBytes(s, mailbox)
	if len(stops) == 0 {
		return out
	}
	out.rules = map[string]hostLocalRule{}
	for _, method := range []string{"Mail", "Rcpt"} {
		callback, _, _ := types.LookupFieldOrMethod(out.session, false, pkg.Types, method)
		if callback == nil {
			continue
		}
		var uses int
		for _, fn := range defs {
			for node := range ast.Preorder(fn.decl.Body) {
				call, ok := node.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 || typeutil.Callee(pkg.TypesInfo, call) != callback {
					continue
				}
				uses++
				producer := firstStringResult(fn, call.Args[0], call)
				if !mailboxResult(defs, producer, mailbox.fn, 0) {
					continue
				}
				point, ok := hostPoint(s, fn, call.Lparen, "The selected SMTP implementation passes the parsed address to this Session method")
				if ok {
					out.rules[method] = hostLocalRule{Kind: "smtp_mailbox_domain", Callback: method, StopBytes: stops,
						Evidence: []protocol.Evidence{point, lexical}}
					if method == "Rcpt" && pkg.PkgPath == "github.com/emersion/go-smtp" && out.server != nil &&
						lexical.SHA256 == smtpParserSource && point.SHA256 == smtpConnectionSource {
						if ctor := defs[out.server]; ctor.decl != nil {
							binding, ok := hostPoint(s, ctor, ctor.decl.Pos(), "This SMTP server dispatches to the backend passed to its constructor")
							if ok && binding.SHA256 == smtpServerSource {
								out.grammar = []protocol.Evidence{lexical, point, binding}
							}
						}
					}
				}
			}
		}
		if uses != 1 {
			delete(out.rules, method)
		}
	}
	return out
}

func firstStringResult(fn propertyFunction, expr ast.Expr, at ast.Node) *types.Func {
	info := fn.pkg.TypesInfo
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return nil
	}
	obj := info.ObjectOf(id)
	for _, st := range fn.decl.Body.List {
		a, ok := st.(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 || a.End() >= at.Pos() {
			continue
		}
		lhs, ok := a.Lhs[0].(*ast.Ident)
		if !ok || info.Defs[lhs] != obj || !hostVariableUnchanged(fn, obj, a.End(), at) {
			continue
		}
		if c, ok := ast.Unparen(a.Rhs[0]).(*ast.CallExpr); ok {
			return typeutil.StaticCallee(info, c)
		}
	}
	return nil
}

// Every nonempty return must forward the same parser result. Error and empty
// reverse paths contribute no domain bytes.
func mailboxResult(defs map[*types.Func]propertyFunction, producer, mailbox *types.Func, depth int) bool {
	if producer == mailbox {
		return true
	}
	fn := defs[producer]
	if fn.decl == nil || depth >= 3 {
		return false
	}
	forwarded := false
	for node := range ast.Preorder(fn.decl.Body) {
		ret, ok := node.(*ast.ReturnStmt)
		if !ok {
			continue
		}
		var next *types.Func
		switch len(ret.Results) {
		case 1:
			if c, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr); ok {
				next = typeutil.StaticCallee(fn.pkg.TypesInfo, c)
			}
		case 2:
			value := fn.pkg.TypesInfo.Types[ret.Results[0]].Value
			if value != nil && value.Kind() == constant.String && constant.StringVal(value) == "" {
				continue
			}
			next = firstStringResult(fn, ret.Results[0], ret)
		}
		if next == nil || !mailboxResult(defs, next, mailbox, depth+1) {
			return false
		}
		forwarded = true
	}
	return forwarded
}

func (src smtpSources) callerRules(s *program.Session, fn propertyFunction, param int, defs map[*types.Func]propertyFunction) []hostLocalRule {
	recv := fn.fn.Signature().Recv()
	if len(src.rules) == 0 || recv == nil || !types.Implements(recv.Type(), src.session) {
		return nil
	}
	var result []hostLocalRule
	for _, name := range []string{"Mail", "Rcpt"} {
		rule, ok := src.rules[name]
		if !ok {
			continue
		}
		obj, _, _ := types.LookupFieldOrMethod(recv.Type(), false, fn.pkg.Types, name)
		method, _ := obj.(*types.Func)
		wrapper := defs[method]
		if wrapper.decl == nil || method.Signature().Params().Len() == 0 {
			continue
		}
		var point protocol.Evidence
		if method == fn.fn && param == 0 {
			point, ok = hostPoint(s, fn, fn.decl.Name.Pos(), "This caller implements the SMTP address callback")
		} else {
			ok = false
			for node := range ast.Preorder(wrapper.decl.Body) {
				call, isCall := node.(*ast.CallExpr)
				if !isCall || param >= len(call.Args) || typeutil.StaticCallee(wrapper.pkg.TypesInfo, call) != fn.fn {
					continue
				}
				sel, selected := ast.Unparen(call.Fun).(*ast.SelectorExpr)
				if !selected || hostIdent(wrapper.pkg.TypesInfo, sel.X) != method.Signature().Recv() {
					continue
				}
				arg := hostParameter(wrapper, call.Args[param], call)
				if arg != nil && *arg == 0 {
					point, ok = hostPoint(s, wrapper, call.Lparen, "This implementation forwards the unchanged SMTP address on its own receiver")
					break
				}
			}
		}
		if ok {
			rule.Evidence = slices.Concat([]protocol.Evidence{point}, rule.Evidence)
			result = append(result, rule)
		}
	}
	return result
}

func plainBreak(block *ast.BlockStmt) bool {
	if len(block.List) != 1 {
		return false
	}
	b, ok := block.List[0].(*ast.BranchStmt)
	return ok && b.Tok == token.BREAK && b.Label == nil
}

func stopByteSet(info *types.Info, expr ast.Expr, ch types.Object, stops *[]int) bool {
	test, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if test.Op == token.LOR {
		return stopByteSet(info, test.X, ch, stops) && stopByteSet(info, test.Y, ch, stops)
	}
	v := info.Types[test.Y].Value
	if test.Op != token.EQL || hostIdent(info, test.X) != ch || v == nil || v.Kind() != constant.Int {
		return false
	}
	b, valid := constant.Int64Val(v)
	if !valid || b < 0 || b > 255 {
		return false
	}
	*stops = append(*stops, int(b))
	return true
}

// Match the selected byte-copy loop after the mailbox separator. The result
// describes returned bytes only; it is not evidence that an arbitrary incoming
// address is accepted.
func mailboxDomainBytes(s *program.Session, fn propertyFunction) ([]int, protocol.Evidence) {
	info := fn.pkg.TypesInfo
	body := fn.decl.Body.List
	for i, stmt := range body {
		loop, ok := stmt.(*ast.ForStmt)
		if !ok || i == 0 || i+3 != len(body) || loop.Init != nil || loop.Post != nil || loop.Cond != nil || len(loop.Body.List) != 5 {
			continue
		}
		write := func(stmt ast.Stmt) (*ast.CallExpr, types.Object) {
			e, ok := stmt.(*ast.ExprStmt)
			if !ok {
				return nil, nil
			}
			c, ok := e.X.(*ast.CallExpr)
			if !ok || len(c.Args) != 1 || !domainCallee(fn.pkg, c, "strings", "WriteByte") {
				return nil, nil
			}
			sel, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr)
			if !ok {
				return nil, nil
			}
			return c, hostIdent(info, sel.X)
		}
		sep, builder := write(body[i-1])
		appendByte, dest := write(loop.Body.List[4])
		if builder == nil || dest != builder || builder.Type().String() != "strings.Builder" {
			continue
		}
		v := info.Types[sep.Args[0]].Value
		if v == nil || v.Kind() != constant.Int || !constant.Compare(v, token.EQL, constant.MakeInt64('@')) {
			continue
		}
		read, ok := loop.Body.List[0].(*ast.AssignStmt)
		if !ok || read.Tok != token.DEFINE || len(read.Lhs) != 2 || len(read.Rhs) != 1 {
			continue
		}
		ch := hostIdent(info, read.Lhs[0])
		eof, ok1 := loop.Body.List[1].(*ast.IfStmt)
		delims, ok2 := loop.Body.List[2].(*ast.IfStmt)
		_, advances := loop.Body.List[3].(*ast.ExprStmt)
		if !ok1 || !ok2 || !advances || ch == nil || !types.Identical(ch.Type().Underlying(), types.Typ[types.Uint8]) ||
			hostIdent(info, appendByte.Args[0]) != ch || eof.Init != nil || eof.Else != nil || delims.Init != nil || delims.Else != nil ||
			hostIdent(info, hostNegated(eof.Cond)) != hostIdent(info, read.Lhs[1]) || !plainBreak(eof.Body) || !plainBreak(delims.Body) {
			continue
		}
		var stops []int
		if !stopByteSet(info, delims.Cond, ch, &stops) {
			continue
		}
		// After the loop allow only a return on error followed by the same
		// builder's String method. Reject additional mutations or producers.
		guard, ok1 := body[i+1].(*ast.IfStmt)
		ret, ok2 := body[i+2].(*ast.ReturnStmt)
		if !ok1 || !ok2 || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 || len(ret.Results) != 2 {
			continue
		}
		failure, ok := guard.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(failure.Results) != 2 {
			continue
		}
		empty := info.Types[failure.Results[0]].Value
		last, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr)
		if empty == nil || empty.Kind() != constant.String || constant.StringVal(empty) != "" ||
			!ok || !domainCallee(fn.pkg, last, "strings", "String") {
			continue
		}
		sel, ok := ast.Unparen(last.Fun).(*ast.SelectorExpr)
		if !ok || hostIdent(info, sel.X) != builder {
			continue
		}
		// The accumulator and copied byte must never escape or be modified
		// through a second reference. Only explicit strings.Builder methods
		// on this accumulator participate in the receipt.
		allowed := map[*ast.Ident]bool{}
		for node := range ast.Preorder(fn.decl.Body) {
			c, isCall := node.(*ast.CallExpr)
			if !isCall {
				continue
			}
			selectCall, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr)
			if !ok || hostIdent(info, selectCall.X) != builder {
				continue
			}
			name := selectCall.Sel.Name
			if domainCallee(fn.pkg, c, "strings", name) && (name == "String" ||
				c == appendByte || c.End() < loop.Pos() && (name == "WriteByte" || name == "WriteString")) {
				if id, ok := ast.Unparen(selectCall.X).(*ast.Ident); ok {
					allowed[id] = true
				}
			}
		}
		closed := true
		for node := range ast.Preorder(fn.decl.Body) {
			switch n := node.(type) {
			case *ast.GoStmt, *ast.DeferStmt, *ast.FuncLit, *ast.LabeledStmt:
				closed = false
			case *ast.ReturnStmt:
				if n != ret {
					if len(n.Results) != 2 {
						closed = false
					} else {
						v := info.Types[n.Results[0]].Value
						if v == nil || v.Kind() != constant.String || constant.StringVal(v) != "" {
							closed = false
						}
					}
				}
			case *ast.Ident:
				if info.Uses[n] == builder && !allowed[n] {
					closed = false
				}
			case *ast.UnaryExpr:
				if n.Op == token.AND && hostIdent(info, n.X) == ch {
					closed = false
				}
			}
		}
		if closed {
			slices.Sort(stops)
			point, ok := hostPoint(s, fn, delims.Pos(), "These delimiter bytes are omitted from the parsed mailbox's domain field")
			if ok {
				return slices.Compact(stops), point
			}
		}
	}
	return nil, protocol.Evidence{}
}
