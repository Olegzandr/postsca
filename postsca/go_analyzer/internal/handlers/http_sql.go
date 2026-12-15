package handlers

import (
	"go/ast"
	"go/constant"
	"go/types"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// From entry to main all imported packages have completed initialization.
// A straight-line registration of a concrete non-DriverContext driver
// selects the lazy dsnConnector branch in the inspected standard library.
func (m *httpPath) sqlOpen(f *httpFrame, site *ast.CallExpr, open *httpFunction, args []httpValue) httpValue {
	if len(args) != 2 || args[0].kind != "text" || args[0].origin != "" || open.pkg == nil {
		return m.stop(f.function, site.Pos(), "sql.Open driver name is not statically established")
	}
	impl := m.location(open, open.fn.Pos(), "database/sql.Open: the registered legacy driver is wrapped in dsnConnector; OpenDB returns a pool without calling Driver.Open or Ping")
	const audited = "683b3e35d41b37f4c80500467fb5a56fab7cc5de922b2c3818aae6bfea971fba"
	if impl.SHA256 != audited {
		return m.stop(f.function, site.Pos(), "The compiled database/sql.Open implementation is outside the audited lazy-open model")
	}
	for _, p := range m.packages {
		if p.Imports["unsafe"] == nil {
			continue
		}
		for _, file := range p.Syntax {
			for _, group := range file.Comments {
				for _, c := range group.List {
					if strings.HasPrefix(c.Text, "//go:linkname ") && strings.Contains(c.Text, "database/sql.") {
						return m.stop(f.function, site.Pos(), "A linker alias into database/sql prevents a closed registry proof")
					}
				}
			}
		}
	}
	registered := false
	packages.Visit([]*packages.Package{f.function.pkg}, func(p *packages.Package) bool {
		if registered || p.TypesInfo == nil || p.Imports["database/sql"] == nil {
			return !registered
		}
		for _, file := range p.Syntax {
			for _, decl := range file.Decls {
				init, ok := decl.(*ast.FuncDecl)
				if !ok || init.Name.Name != "init" || init.Recv != nil || init.Body == nil || len(init.Body.List) != 1 {
					continue
				}
				stmt, ok := init.Body.List[0].(*ast.ExprStmt)
				if !ok {
					continue
				}
				call, ok := stmt.X.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					continue
				}
				fn := typeutil.StaticCallee(p.TypesInfo, call)
				name := p.TypesInfo.Types[call.Args[0]].Value
				if fn == nil || fn.FullName() != "database/sql.Register" || name == nil ||
					name.Kind() != constant.String || constant.StringVal(name) != args[0].text {
					continue
				}
				driver := p.TypesInfo.TypeOf(call.Args[1])
				if _, abstract := driver.Underlying().(*types.Interface); abstract {
					continue
				}
				if method, _, _ := types.LookupFieldOrMethod(driver, false, nil, "OpenConnector"); method != nil {
					continue
				}
				point, err := m.session.Evidence(p.Fset, call.Pos(), "Unconditional sql.Register of driver "+args[0].text+" with a concrete type without OpenConnector")
				if err != nil {
					continue
				}
				point.Function = p.PkgPath + ".init"
				m.startupEvidence = append(m.startupEvidence, point, impl)
				registered = true
				return false
			}
		}
		return true
	}, nil)
	if !registered {
		return m.stop(f.function, site.Pos(), "No unconditional registration of this concrete non-DriverContext driver was proved; sql.Open may fail")
	}
	return httpValue{kind: "tuple", items: []httpValue{{kind: "sql_pool"}, {kind: "nil"}}}
}
