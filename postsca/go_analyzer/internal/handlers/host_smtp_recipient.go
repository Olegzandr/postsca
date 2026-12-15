package handlers

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

// Source contracts for go-smtp, including module replacements. On a normal
// recipient transaction parseMailbox copies the nonempty domain, parsePath
// preserves it, and handleRcpt supplies that value to the backend. The field
// can contain an ordinary ASCII DNS label. A different implementation keeps
// the weaker lexical evidence until its full parser contract is established.
const (
	smtpParserSource     = "60d1dede5634937687f1316f80a5b63e50fc67ea68a09b87566e1ea9da4d57c0"
	smtpConnectionSource = "547c0c1992c162cd8b4b1b22f95f8e6df110e2229413c41bf490096f18faee14"
	smtpServerSource     = "7608c83866587c43c03ef68da49b9519f7b7dc1f08c8c09e13c150ee77c441a4"
)

type smtpRecipientSource struct {
	Kind     string              `json:"kind"`
	Evidence []protocol.Evidence `json:"evidence"`
}

func linkedHostMethod(fn *types.Func, image *executableInventory) bool {
	if fn == nil || image == nil || fn.Signature().Recv() == nil {
		return false
	}
	recv := types.TypeString(fn.Signature().Recv().Type(), func(*types.Package) string { return "" })
	if strings.HasPrefix(recv, "*") {
		recv = "(" + recv + ")"
	}
	return image.names[fn.Pkg().Path()+"."+recv+"."+fn.Name()]
}

func ownMethod(owner propertyFunction, c *ast.CallExpr) *types.Func {
	sel, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr)
	recv := owner.fn.Signature().Recv()
	if !ok || recv == nil || hostIdent(owner.pkg.TypesInfo, sel.X) != recv {
		return nil
	}
	return typeutil.StaticCallee(owner.pkg.TypesInfo, c)
}

// A constructor result which is discarded or replaced does not bind the
// callback. Check the selected application for subsequent writes or aliases
// of the server slot and its public Backend field.
func retainedSMTPServer(u hostUse, constructor *types.Func, defs map[*types.Func]propertyFunction) bool {
	info := u.fn.pkg.TypesInfo
	var store *ast.SelectorExpr
	for node := range ast.Preorder(u.fn.decl.Body) {
		a, ok := node.(*ast.AssignStmt)
		if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 || ast.Unparen(a.Rhs[0]) != u.call {
			continue
		}
		store, _ = ast.Unparen(a.Lhs[0]).(*ast.SelectorExpr)
		break
	}
	if store == nil || hostIdent(info, store.X) != u.fn.fn.Signature().Recv() || info.Selections[store] == nil {
		return false
	}
	slot := info.Selections[store].Obj()
	backend, _, _ := types.LookupFieldOrMethod(constructor.Signature().Results().At(0).Type(), true, constructor.Pkg(), "Backend")
	if backend == nil {
		return false
	}
	for _, owner := range defs {
		writes := func(e ast.Expr) bool {
			selector, ok := ast.Unparen(e).(*ast.SelectorExpr)
			if !ok || selector == store {
				return false
			}
			sel := owner.pkg.TypesInfo.Selections[selector]
			return sel != nil && (sel.Obj() == slot || sel.Obj() == backend)
		}
		for node := range ast.Preorder(owner.decl.Body) {
			switch st := node.(type) {
			case *ast.AssignStmt:
				for _, lhs := range st.Lhs {
					if writes(lhs) {
						return false
					}
				}
			case *ast.UnaryExpr:
				if st.Op == token.AND && writes(st.X) {
					return false
				}
			}
		}
	}
	return true
}

// Select the concrete session returned by this registered backend. Interface
// membership or the name of a callback on an unrelated receiver is insufficient.
func (src smtpSources) registration(s *program.Session, session types.Type, uses hostUses, defs map[*types.Func]propertyFunction, image *executableInventory) []protocol.Evidence {
	for _, u := range uses[src.server] {
		owner := u.fn
		recv := owner.fn.Signature().Recv()
		if recv == nil || len(u.call.Args) != 1 || owner.pkg.Module == nil || !owner.pkg.Module.Main ||
			hostIdent(owner.pkg.TypesInfo, u.call.Args[0]) != recv || !linkedHostMethod(owner.fn, image) || !liveConfigUse(u) {
			continue
		}
		method, _, _ := types.LookupFieldOrMethod(recv.Type(), false, owner.pkg.Types, "NewSession")
		factory, _ := method.(*types.Func)
		f := defs[factory]
		if f.decl == nil || !linkedHostMethod(factory, image) || factory.Signature().Results().Len() != 2 ||
			!types.Identical(factory.Signature().Results().At(0).Type().Underlying(), src.session) {
			continue
		}
		body := f.decl.Body.List
		if len(body) == 0 {
			continue
		}
		ret, ok := body[len(body)-1].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 2 || hostIdent(f.pkg.TypesInfo, ret.Results[1]) != types.Universe.Lookup("nil") ||
			!types.Identical(f.pkg.TypesInfo.TypeOf(ret.Results[0]), session) {
			continue
		}
		b, ok1 := hostPoint(s, owner, u.call.Lparen, "The selected server is constructed with this concrete backend")
		r, ok2 := hostPoint(s, f, ret.Pos(), "The successful backend factory returns this concrete SMTP session")
		if ok1 && ok2 && retainedSMTPServer(u, src.server, defs) {
			return []protocol.Evidence{b, r}
		}
	}
	return nil
}

// A successful initializer writes an allocated object to this receiver field.
// The same initializer is used by the sender callback. This is the established
// transaction state, before the value of the next recipient is supplied.
func readyTransactionField(s *program.Session, fn propertyFunction, guard *ast.IfStmt, defs map[*types.Func]propertyFunction, uses hostUses, image *executableInventory) []protocol.Evidence {
	info := fn.pkg.TypesInfo
	test, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || test.Op != token.EQL || hostIdent(info, test.Y) != types.Universe.Lookup("nil") || guard.Init != nil || guard.Else != nil {
		return nil
	}
	field, ok := ast.Unparen(test.X).(*ast.SelectorExpr)
	if !ok || hostIdent(info, field.X) != fn.fn.Signature().Recv() || info.Selections[field] == nil || info.Selections[field].Kind() != types.FieldVal {
		return nil
	}
	slot := info.Selections[field].Obj()
	sender, _, _ := types.LookupFieldOrMethod(fn.fn.Signature().Recv().Type(), false, fn.pkg.Types, "Mail")
	for node := range ast.Preorder(guard.Body) {
		c, ok := node.(*ast.CallExpr)
		if !ok {
			continue
		}
		init := defs[ownMethod(fn, c)]
		if init.decl == nil || !linkedHostMethod(init.fn, image) {
			continue
		}
		var senderUse hostUse
		for _, u := range uses[init.fn] {
			if u.fn.fn == sender && ownMethod(u.fn, u.call) == init.fn && liveConfigUse(u) {
				senderUse = u
				break
			}
		}
		if senderUse.call == nil {
			continue
		}
		body := init.decl.Body.List
		if len(body) < 2 {
			continue
		}
		ret, ok := body[len(body)-1].(*ast.ReturnStmt)
		a, assigned := body[len(body)-2].(*ast.AssignStmt)
		if !ok || len(ret.Results) == 0 || hostIdent(init.pkg.TypesInfo, ret.Results[len(ret.Results)-1]) != types.Universe.Lookup("nil") ||
			!assigned || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			continue
		}
		lhs, ok := ast.Unparen(a.Lhs[0]).(*ast.SelectorExpr)
		if !ok || hostIdent(init.pkg.TypesInfo, lhs.X) != init.fn.Signature().Recv() || init.pkg.TypesInfo.Selections[lhs] == nil ||
			init.pkg.TypesInfo.Selections[lhs].Obj() != slot {
			continue
		}
		maker := defs[firstStringResult(init, a.Rhs[0], a)]
		if maker.decl == nil || len(maker.decl.Body.List) == 0 {
			continue
		}
		success, ok := maker.decl.Body.List[len(maker.decl.Body.List)-1].(*ast.ReturnStmt)
		if !ok || len(success.Results) != 2 || hostIdent(maker.pkg.TypesInfo, success.Results[1]) != types.Universe.Lookup("nil") {
			continue
		}
		ptr, ok := ast.Unparen(success.Results[0]).(*ast.UnaryExpr)
		if !ok || ptr.Op != token.AND {
			continue
		}
		send, ok1 := hostPoint(s, senderUse.fn, senderUse.call.Lparen, "The sender callback initializes this same session before the next recipient")
		value, ok2 := hostPoint(s, maker, success.Pos(), "Successful initialization returns a non-nil transaction object")
		write, ok3 := hostPoint(s, init, a.Pos(), "The object is stored in the same receiver field tested by the recipient callback")
		if ok1 && ok2 && ok3 {
			return []protocol.Evidence{send, value, write}
		}
	}
	return nil
}

// Only straight-line forwarding, checked character guards and bookkeeping
// with inert arguments can precede this site in an initialized transaction.
func smtpRecipientEdge(s *program.Session, fn propertyFunction, param int, at *ast.CallExpr, defs map[*types.Func]propertyFunction, uses hostUses, image *executableInventory) ([]protocol.Evidence, bool) {
	var evidence []protocol.Evidence
	info := fn.pkg.TypesInfo
	obj := fn.fn.Signature().Params().At(param)
	for _, stmt := range fn.decl.Body.List {
		targetStmt := stmt
		if st, ok := stmt.(*ast.IfStmt); ok && st.Init != nil {
			targetStmt = st.Init
		}
		if hostStatementCall(targetStmt) == at {
			for _, arg := range at.Args {
				if _, ok := ast.Unparen(arg).(*ast.Ident); !ok && info.Types[arg].Value == nil {
					return nil, false
				}
			}
			return evidence, true
		}
		if guard, ok := stmt.(*ast.IfStmt); ok {
			if r := hostRuneGuard(s, fn, guard, obj, defs); r != nil && r.MaxRune != nil && *r.MaxRune >= 'z' {
				evidence = append(evidence, r.Evidence...)
				continue
			}
			if points := readyTransactionField(s, fn, guard, defs, uses, image); len(points) > 0 {
				evidence = append(evidence, points...)
				continue
			}
			return nil, false
		}
		if _, returns := stmt.(*ast.ReturnStmt); returns {
			return nil, false
		}
		call := hostStatementCall(stmt)
		d, deferred := stmt.(*ast.DeferStmt)
		if deferred {
			call = d.Call
		}
		if call == nil {
			return nil, false
		}
		callee := typeutil.StaticCallee(info, call)
		if callee == nil || callee.Pkg() == nil {
			return nil, false
		}
		switch callee.Pkg().Path() + "." + callee.Name() {
		case "sync.Lock", "runtime/trace.NewTask":
			if deferred {
				return nil, false
			}
		case "sync.Unlock", "runtime/trace.End":
			if !deferred {
				return nil, false
			}
		default:
			return nil, false
		}
		for node := range ast.Preorder(call) {
			switch n := node.(type) {
			case *ast.CallExpr:
				if n != call {
					return nil, false
				}
			case *ast.Ident:
				if info.ObjectOf(n) == obj {
					return nil, false
				}
			}
		}
	}
	return nil, false
}

func (src smtpSources) recipientSource(s *program.Session, fn propertyFunction, param int, at *ast.CallExpr, defs map[*types.Func]propertyFunction, uses hostUses, image *executableInventory) *smtpRecipientSource {
	if len(src.grammar) != 3 || !linkedHostMethod(fn.fn, image) {
		return nil
	}
	recv := fn.fn.Signature().Recv().Type()
	method, _, _ := types.LookupFieldOrMethod(recv, false, fn.pkg.Types, "Rcpt")
	callback, _ := method.(*types.Func)
	wrapper := defs[callback]
	if wrapper.decl == nil || !linkedHostMethod(callback, image) {
		return nil
	}
	path, ok := smtpRecipientEdge(s, fn, param, at, defs, uses, image)
	if !ok {
		return nil
	}
	var forwarded protocol.Evidence
	if callback == fn.fn && param == 0 {
		forwarded, ok = hostPoint(s, fn, fn.decl.Name.Pos(), "The SMTP recipient callback supplies its original address")
	} else {
		ok = false
		for _, u := range uses[fn.fn] {
			if u.fn.fn != callback || ownMethod(wrapper, u.call) != fn.fn || param >= len(u.call.Args) {
				continue
			}
			arg := hostParameter(wrapper, u.call.Args[param], u.call)
			if arg == nil || *arg != 0 {
				continue
			}
			more, accepted := smtpRecipientEdge(s, wrapper, 0, u.call, defs, uses, image)
			if !accepted {
				continue
			}
			forwarded, ok = hostPoint(s, wrapper, u.call.Lparen, "The registered callback forwards its recipient to this method on the same session")
			if ok {
				path = slices.Concat(more, path)
				break
			}
		}
	}
	if !ok {
		return nil
	}
	binding := src.registration(s, recv, uses, defs, image)
	site, ok := hostPoint(s, fn, at.Lparen, "The original envelope address reaches this argument in normal recipient processing")
	if len(binding) == 0 || !ok {
		return nil
	}
	return &smtpRecipientSource{"smtp_envelope_recipient", slices.Concat(src.grammar, binding, path, []protocol.Evidence{forwarded, site})}
}
