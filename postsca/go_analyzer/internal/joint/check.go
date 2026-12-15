// Package joint checks selected static observations against one simple execution
// of the selected Go executable. Its facts come exclusively from the open parse.
package joint

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"sort"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

type decision struct {
	status, code, reason string
}

type machine struct {
	session      *program.Session
	pkg          *packages.Package
	packages     map[string]*packages.Package
	entry        *ast.FuncDecl
	sites        [2]*ast.CallExpr
	receivers    [2]*instance
	visited      [2]bool
	locals       map[*types.Var]value
	sameReceiver bool
	proof        []protocol.Evidence
	proofErr     error
	stop         *decision
	exclusion    *decision
	returned     bool
}

// Check evaluates exactly the selected pair, including when both case refs
// identify the same call. The wire session owns and authenticates the refs.
func Check(ctx context.Context, session *program.Session, sites []protocol.Evidence, sameReceiver bool) (string, protocol.Basis) {
	m := &machine{session: session, locals: map[*types.Var]value{}, sameReceiver: sameReceiver,
		proof: []protocol.Evidence{}}
	if len(sites) != 2 {
		return m.result("UNKNOWN", "unsupported", "This checker needs exactly two selected cases")
	}
	roots, all, err := session.Load(ctx)
	if err != nil {
		return m.result("UNKNOWN", "joint_snapshot_unavailable", err.Error())
	}
	m.packages = all
	for _, pkg := range roots {
		if pkg.Name != "main" {
			continue
		}
		for _, file := range pkg.Syntax {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || fn.Name.Name != "main" || fn.Body == nil {
					continue
				}
				selected := locate(session, pkg, fn, sites)
				if selected[0] != nil && selected[1] != nil {
					m.pkg, m.entry, m.sites = pkg, fn, selected
				}
			}
		}
	}
	if m.entry == nil {
		return m.result("UNKNOWN", "joint_scope_unknown", "The two cases must identify typed call expressions in the same main entry point and source snapshot")
	}
	m.proof = append(m.proof, sites...)
	// Execution starts after package initialization. An opaque initializer
	// could panic, block, or launch a goroutine before main is entered.
	if !m.transparentInit(m.pkg, map[*packages.Package]bool{}) {
		return m.result("UNKNOWN", "joint_initialization_unknown", "Reaching main is unverified because the executable has unmodeled package initialization")
	}
	m.note(m.pkg, m.entry.Pos(), "Start of the main entry point after verified package initialization")
	m.block(m.entry.Body)
	if m.stop != nil {
		return m.result(m.stop.status, m.stop.code, m.stop.reason)
	}
	if m.exclusion != nil {
		return m.result(m.exclusion.status, m.exclusion.code, m.exclusion.reason)
	}
	return m.result("UNKNOWN", "joint_scope_unknown", "The selected calls were not both resolved by the local path checker")
}

func locate(session *program.Session, pkg *packages.Package, fn *ast.FuncDecl, sites []protocol.Evidence) [2]*ast.CallExpr {
	var calls [2]*ast.CallExpr
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch expr := n.(type) {
		case *ast.FuncLit:
			return false // another activation
		case *ast.CallExpr:
			p := pkg.Fset.PositionFor(expr.Lparen, false)
			for i, site := range sites {
				if p.Filename == site.File && p.Line == site.Line && p.Column == site.Column {
					got, err := session.Evidence(pkg.Fset, expr.Lparen, "")
					if err == nil && got.SHA256 == site.SHA256 {
						calls[i] = expr
					}
				}
			}
		}
		return true
	})
	return calls
}

func (m *machine) result(status, code, reason string) (string, protocol.Basis) {
	if m.proofErr != nil {
		status, code, reason = "UNKNOWN", "joint_snapshot_unavailable", m.proofErr.Error()
	}
	return status, protocol.Basis{Code: code, Reason: reason, Evidence: m.proof}
}

func (m *machine) note(pkg *packages.Package, pos token.Pos, detail string) {
	ev, err := m.session.Evidence(pkg.Fset, pos, detail)
	if err != nil {
		m.proofErr = err
		m.stop = &decision{"UNKNOWN", "joint_snapshot_unavailable", err.Error()}
		return
	}
	for _, file := range pkg.Syntax {
		if !contains(file, pos) {
			continue
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && contains(fn, pos) {
				if named, ok := pkg.TypesInfo.Defs[fn.Name].(*types.Func); ok {
					ev.Function = named.FullName()
				}
				break
			}
		}
		break
	}
	m.proof = append(m.proof, ev)
}

func (m *machine) unknown(pos token.Pos, code, reason string) {
	m.note(m.pkg, pos, reason)
	m.stop = &decision{"UNKNOWN", code, reason}
}

func (m *machine) transparentInit(pkg *packages.Package, seen map[*packages.Package]bool) bool {
	if seen[pkg] {
		return true
	}
	seen[pkg] = true
	if len(pkg.OtherFiles) != 0 || pkg.TypesInfo == nil || len(pkg.Syntax) == 0 {
		return false
	}
	for _, init := range pkg.TypesInfo.InitOrder {
		if pkg.TypesInfo.Types[init.Rhs].Value == nil {
			m.note(pkg, init.Rhs.Pos(), "Package variable initializer with unverified effects")
			return false
		}
	}
	for _, file := range pkg.Syntax {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "init" && (fn.Body == nil || len(fn.Body.List) != 0) {
				m.note(pkg, fn.Pos(), "Package init function with unverified effects")
				return false
			}
		}
	}
	names := make([]string, 0, len(pkg.Imports))
	for name := range pkg.Imports {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !m.transparentInit(pkg.Imports[name], seen) {
			return false
		}
	}
	return true
}

func contains(n ast.Node, point token.Pos) bool {
	return n != nil && n.Pos() <= point && point < n.End()
}

func (m *machine) block(b *ast.BlockStmt) {
	for _, stmt := range b.List {
		if m.stop != nil || m.returned {
			return
		}
		switch s := stmt.(type) {
		case *ast.EmptyStmt:
		case *ast.BlockStmt:
			m.block(s)
		case *ast.AssignStmt:
			m.assign(s)
		case *ast.DeclStmt:
			m.declare(s)
		case *ast.ExprStmt:
			if call, ok := s.X.(*ast.CallExpr); ok {
				m.call(call)
			} else {
				m.unknown(s.Pos(), "joint_statement_unknown", "Expression statement outside the modeled fragment")
			}
		case *ast.IfStmt:
			m.branch(s)
		case *ast.ReturnStmt:
			m.note(m.pkg, s.Pos(), "Return from main before both selected calls have been reached")
			m.returned = true
			if m.exclusion == nil {
				m.exclusion = &decision{"FALSE", "joint_return_before_pair", "main returns before visiting both selected calls"}
			}
		default:
			m.unknown(s.Pos(), "joint_statement_unknown", fmt.Sprintf("Unmodeled control flow or effect in main: %T", s))
		}
	}
}

func (m *machine) branch(s *ast.IfStmt) {
	if s.Init != nil {
		m.unknown(s.Init.Pos(), "joint_statement_unknown", "If with initializer outside the local path fragment")
		return
	}
	condition := m.eval(s.Cond)
	if m.stop != nil {
		if m.terminalAlternatives(s) {
			reason := "The selected calls occupy opposite arms of a final if/else with a side-effect-free guard; neither arm can enter the other"
			m.note(m.pkg, s.If, reason)
			m.stop = &decision{"FALSE", "joint_exclusive_branches", reason}
		}
		return
	}
	if !condition.isBool {
		m.unknown(s.Cond.Pos(), "joint_guard_unknown", "The if guard is not a known boolean on this path")
		return
	}
	m.note(m.pkg, s.Cond.Pos(), fmt.Sprintf("Guard evaluates to %t at this if", condition.boolean))
	// Save a contradiction only for this pair. Finish walking the selected
	// path before accepting a negative conclusion (e.g. an unsupported goto).
	left, right := m.sites[0].Pos(), m.sites[1].Pos()
	if contains(s.Body, left) && contains(s.Else, right) || contains(s.Body, right) && contains(s.Else, left) {
		m.exclusion = &decision{"FALSE", "joint_exclusive_branches", "The selected calls occupy opposite arms of this if/else on the checked execution of main"}
	} else if !condition.boolean && (contains(s.Body, left) || contains(s.Body, right)) ||
		condition.boolean && (contains(s.Else, left) || contains(s.Else, right)) {
		m.exclusion = &decision{"FALSE", "joint_guard_false", "The known guard value at this point excludes the branch containing a selected call"}
	}
	if condition.boolean {
		m.block(s.Body)
		return
	}
	switch alternate := s.Else.(type) {
	case *ast.BlockStmt:
		m.block(alternate)
	case *ast.IfStmt:
		m.branch(alternate)
	}
}

// Even when the guard value is unavailable, a final, non-reentrant if/else
// with one transparent call per arm cannot execute both selected sites.
func (m *machine) terminalAlternatives(s *ast.IfStmt) bool {
	list := m.entry.Body.List
	alternate, ok := s.Else.(*ast.BlockStmt)
	if !ok || list[len(list)-1] != s || len(s.Body.List) != 1 || len(alternate.List) != 1 {
		return false
	}
	for _, arm := range []*ast.BlockStmt{s.Body, alternate} {
		stmt, ok := arm.List[0].(*ast.ExprStmt)
		if !ok {
			return false
		}
		call, ok := stmt.X.(*ast.CallExpr)
		if !ok || call != m.sites[0] && call != m.sites[1] || !readOnly(call.Fun) || len(call.Args) != 0 {
			return false
		}
		fn := typeutil.StaticCallee(m.pkg.TypesInfo, call)
		if fn == nil || fn.Pkg() == nil {
			return false
		}
		decl := functionDecl(m.packages[fn.Pkg().Path()], fn)
		if decl == nil || decl.Body == nil || len(decl.Body.List) != 0 {
			return false
		}
	}
	if readOnly(s.Cond) {
		return true
	}
	// A typed call with a single read-only return also cannot re-enter main.
	call, ok := ast.Unparen(s.Cond).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	fn := typeutil.StaticCallee(m.pkg.TypesInfo, call)
	if fn == nil || fn.Pkg() == nil || fn.Signature().Recv() != nil || !readOnly(call.Fun) {
		return false
	}
	decl := functionDecl(m.packages[fn.Pkg().Path()], fn)
	if decl == nil || decl.Body == nil || len(decl.Body.List) != 1 {
		return false
	}
	ret, ok := decl.Body.List[0].(*ast.ReturnStmt)
	return ok && len(ret.Results) == 1 && readOnly(ret.Results[0])
}

func readOnly(expr ast.Expr) bool {
	safe := true
	ast.Inspect(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr, *ast.FuncLit:
			safe = false
		case *ast.UnaryExpr:
			if x.Op == token.ARROW {
				safe = false
			}
		}
		return safe
	})
	return safe
}
