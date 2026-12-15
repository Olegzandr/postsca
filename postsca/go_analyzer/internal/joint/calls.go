package joint

import (
	"fmt"
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

func (m *machine) call(call *ast.CallExpr) {
	info := m.pkg.TypesInfo
	fn := typeutil.StaticCallee(info, call)
	if fn == nil || fn.Pkg() == nil {
		m.unknown(call.Lparen, "joint_call_unknown", "Call target or its effects are unverified")
		return
	}
	var receiver *instance
	if fn.Signature().Recv() != nil {
		selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok || info.Selections[selector] == nil || info.Selections[selector].Kind() != types.MethodVal ||
			len(info.Selections[selector].Index()) != 1 {
			m.unknown(call.Lparen, "joint_receiver_unknown", "The method call must have a directly bound concrete receiver")
			return
		}
		receiver = m.eval(selector.X).object
		if m.stop != nil {
			return
		}
		if receiver == nil {
			m.unknown(call.Lparen, "joint_receiver_unknown", "The receiver does not identify a known non-nil local object")
			return
		}
		if _, pointer := types.Unalias(fn.Signature().Recv().Type()).(*types.Pointer); !pointer && m.sameReceiver &&
			(call == m.sites[0] || call == m.sites[1]) {
			m.unknown(call.Lparen, "joint_receiver_unknown", "A value receiver is copied on method entry; this checker verifies shared pointer receivers")
			return
		}
	}
	for _, arg := range call.Args {
		if info.Types[arg].Value == nil {
			m.unknown(arg.Pos(), "joint_call_unknown", "Unverified argument evaluation or receiver escape")
			return
		}
	}
	owner := m.packages[fn.Pkg().Path()]
	decl := functionDecl(owner, fn)
	if decl == nil || decl.Body == nil || len(decl.Body.List) != 0 {
		m.unknown(call.Lparen, "joint_call_unknown", "Termination and effects of "+fn.FullName()+" are unverified")
		return
	}
	m.note(owner, decl.Pos(), "Verified empty body of "+fn.FullName())
	for i, selected := range m.sites {
		if selected != call {
			continue
		}
		m.visited[i], m.receivers[i] = true, receiver
		detail := fmt.Sprintf("Reached selected case %d at %s", i+1, fn.FullName())
		if receiver != nil {
			detail += " on object " + receiver.id
		}
		m.note(m.pkg, call.Lparen, detail)
	}
	if !m.visited[0] || !m.visited[1] {
		return
	}
	if m.sameReceiver {
		l, r := m.receivers[0], m.receivers[1]
		if l == nil || r == nil {
			m.unknown(call.Lparen, "joint_receiver_unknown", "One of the selected calls has no concrete receiver")
			return
		}
		if l != r {
			if l.zeroSize || r.zeroSize {
				m.unknown(call.Lparen, "joint_receiver_unknown", "Distinct zero-size allocations need not have distinct pointer values")
				return
			}
			m.exclusion = &decision{"FALSE", "joint_different_objects", "The chosen methods are invoked on distinct allocations " + l.id + " and " + r.id}
			return
		}
		m.stop = &decision{"TRUE", "joint_path_confirmed", "Both selected calls execute on the verified main path on the same receiver " + l.id}
		return
	}
	m.stop = &decision{"TRUE", "joint_path_confirmed", "Both selected observations execute on the verified path in main"}
}

func functionDecl(pkg *packages.Package, fn *types.Func) *ast.FuncDecl {
	if pkg == nil || pkg.TypesInfo == nil {
		return nil
	}
	for _, file := range pkg.Syntax {
		for _, d := range file.Decls {
			if decl, ok := d.(*ast.FuncDecl); ok && pkg.TypesInfo.Defs[decl.Name] == fn.Origin() {
				return decl
			}
		}
	}
	return nil
}
