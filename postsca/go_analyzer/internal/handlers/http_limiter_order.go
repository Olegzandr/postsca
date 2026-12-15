package handlers

import (
	"fmt"
	"go/ast"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// The audited net/http sources include unrelated local aliases. External
// aliases into the package and local aliases of the proof's symbols veto it.
// The broader package veto still applies to generic absence proofs.
func blocksLimiterOrder(pkg, directive string) bool {
	if pkg != "net/http" {
		return strings.Contains(directive, "net/http.")
	}
	lower := strings.ToLower(directive)
	return strings.Contains(lower, "maxbytes") || strings.Contains(lower, "globaloptionshandler")
}

// The pinned handler sets the header before the synchronous discard/read. All
// other typed references (including function values in unrelated packages) veto
// the proof. MaxBytesHandler itself must have no callers or linked implementation.
func limiterOrder(all map[string]*packages.Package, files map[string]string, normal, control *executableInventory) map[string]any {
	p := all["net/http"]
	const audited = "e7196228659c7e8075e4d4e1294a6ca141d33ef562b77197413ad39682fe21ff"
	if p == nil || p.Module != nil || len(p.OtherFiles) > 0 || packageDigest(p, files) != audited || control.names["net/http.MaxBytesHandler"] ||
		normal.names["net/http.MaxBytesHandler"] || !control.names["net/http.MaxBytesReader"] ||
		normal.readerBody || !slices.Equal(normal.readerSites, []string{"net/http.globalOptionsHandler.ServeHTTP:3973"}) {
		return nil
	}
	reader, handler := p.Types.Scope().Lookup("MaxBytesReader"), p.Types.Scope().Lookup("MaxBytesHandler")
	if reader == nil || handler == nil {
		return nil
	}
	var sites []string
	for _, q := range all {
		if q.TypesInfo == nil {
			continue
		}
		for pos, obj := range q.TypesInfo.Uses {
			if obj != reader && obj != handler {
				continue
			}
			point := q.Fset.PositionFor(pos.Pos(), false)
			if obj == handler || q != p || filepath.Base(point.Filename) != "server.go" || (point.Line != 3973 && point.Line != 4090) {
				return nil
			}
			sites = append(sites, fmt.Sprintf("server.go:%d", point.Line))
		}
	}
	slices.Sort(sites)
	if !slices.Equal(sites, []string{"server.go:3973", "server.go:4090"}) {
		return nil
	}
	var steps []map[string]any
	for _, file := range p.Syntax {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "ServeHTTP" {
				continue
			}
			obj, ok := p.TypesInfo.Defs[fn.Name].(*types.Func)
			if ok && obj.FullName() == "(net/http.globalOptionsHandler).ServeHTTP" {
				steps = optionsReadOrder(p, fn)
			}
		}
	}
	if len(steps) != 3 {
		return nil
	}
	return map[string]any{"package_sha256": audited, "reader_uses": sites, "linked_reader_sites": normal.readerSites, "handler": "net/http.globalOptionsHandler.ServeHTTP",
		"statements": steps,
		"order":      []string{"response header set", "limited reader created", "synchronous io.Copy to io.Discard"}}
}

// Inspect the two sequential statements and the two statements in the guarded
// read, preserving the identity of the limited reader passed to io.Copy.
func optionsReadOrder(p *packages.Package, fn *ast.FuncDecl) []map[string]any {
	if fn.Body == nil || len(fn.Body.List) != 2 {
		return nil
	}
	header, ok := fn.Body.List[0].(*ast.ExprStmt)
	branch, cond := fn.Body.List[1].(*ast.IfStmt)
	if !ok || !cond || branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 2 {
		return nil
	}
	create, ok := branch.Body.List[0].(*ast.AssignStmt)
	read, plain := branch.Body.List[1].(*ast.ExprStmt)
	if !ok || !plain || len(create.Lhs) != 1 || len(create.Rhs) != 1 {
		return nil
	}
	var steps []map[string]any
	for _, step := range []struct {
		expr   ast.Expr
		target string
	}{
		{header.X, "(net/http.Header).Set"}, {create.Rhs[0], "net/http.MaxBytesReader"}, {read.X, "io.Copy"},
	} {
		call, ok := step.expr.(*ast.CallExpr)
		if !ok {
			return nil
		}
		callee := typeutil.StaticCallee(p.TypesInfo, call)
		if callee == nil || callee.FullName() != step.target {
			return nil
		}
		loc := p.Fset.PositionFor(call.Pos(), false)
		steps = append(steps, map[string]any{"callee": step.target, "file": loc.Filename, "line": loc.Line})
	}
	copyCall := read.X.(*ast.CallExpr)
	if len(copyCall.Args) != 2 {
		return nil
	}
	lhs, ok := create.Lhs[0].(*ast.Ident)
	arg, isIdent := copyCall.Args[1].(*ast.Ident)
	if !ok || !isIdent || p.TypesInfo.Defs[lhs] == nil || p.TypesInfo.Defs[lhs] != p.TypesInfo.Uses[arg] {
		return nil
	}
	return steps
}
