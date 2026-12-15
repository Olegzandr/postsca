package handlers

import (
	"context"
	"go/ast"
	"go/token"
	"go/types"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

const netModule = "golang.org/x/net"
const netHTTP2 = netModule + "/http2"
const netHTML = netModule + "/html"
const otelSDK = "go.opentelemetry.io/otel/sdk"
const otelResource = otelSDK + "/resource"

// DomainPath is a proof about one modeled object on one static path. It never
// claims that the operation ran or that the collection of paths is exhaustive.
type DomainPath struct {
	Model      string              `json:"model"`
	Types      []string            `json:"object_types"`
	Operation  protocol.Binding    `json:"operation"`
	Properties map[string]any      `json:"properties"`
	Evidence   []protocol.Evidence `json:"evidence"`
}

type domainProgram struct {
	ctx     context.Context
	session *program.Session
	ref     protocol.ProjectRef
	all     map[string]*packages.Package
	main    propertyFunction
}

func DomainStaticPaths(ctx context.Context, session *program.Session, ref protocol.ProjectRef) ([]DomainPath, error) {
	roots, all, err := session.Load(ctx)
	if err != nil {
		return nil, err
	}
	main, _ := propertyMain(roots, propertyFunctionsFromRoots(roots))
	s := domainProgram{ctx, session, ref, all, main}
	paths := []DomainPath{}
	paths = append(paths, s.httpStages()...)
	paths = append(paths, s.otelPaths()...)
	paths = append(paths, s.localObjectPaths()...)
	paths = append(paths, s.gjsonPaths()...)
	return paths, nil
}

func propertyFunctionsFromRoots(roots []*packages.Package) map[*types.Func]propertyFunction {
	initial := make(map[string]*packages.Package, len(roots))
	for _, pkg := range roots {
		initial[pkg.PkgPath] = pkg
	}
	return propertyFunctions(initial)
}

func domainBinding(module, pkg, symbol string) protocol.Binding {
	return protocol.Binding{ID: "operation", ComponentID: "implementation", Module: module, Package: pkg, Symbol: symbol}
}

func (s domainProgram) declaration(binding protocol.Binding) propertyFunction {
	pkg := s.all[binding.Package]
	if pkg == nil || pkg.Module == nil || pkg.Module.Replace != nil || pkg.TypesInfo == nil {
		return propertyFunction{}
	}
	symbol := resolveOperationSymbol(pkg, binding)
	if symbol.fn == nil || symbol.specialized || symbol.openAlias || symbol.fn.Pkg() != pkg.Types {
		return propertyFunction{}
	}
	for _, file := range pkg.Syntax {
		for _, node := range file.Decls {
			if decl, ok := node.(*ast.FuncDecl); ok && decl.Body != nil && pkg.TypesInfo.Defs[decl.Name] == symbol.fn {
				return propertyFunction{pkg, symbol.fn, decl}
			}
		}
	}
	return propertyFunction{}
}

func (s domainProgram) point(fn propertyFunction, pos token.Pos, detail string) (protocol.Evidence, bool) {
	evidence, err := s.session.Evidence(fn.pkg.Fset, pos, detail)
	if err == nil {
		evidence.Function = fn.fn.FullName()
	}
	return evidence, err == nil
}

func (s domainProgram) reachable(op protocol.Binding) []protocol.Evidence {
	request := protocol.ConditionRequest{ProtocolVersion: "2.0.0", RequestID: "domain-static-paths", ProjectRef: s.ref,
		Condition: protocol.Condition{ID: "domain_entry", Kind: "operation", State: "reachable", Binding: op}}
	result := (OperationReachable{}).Check(s.ctx, s.session, request)
	if result.Status == "TRUE" && result.Basis.Code == "reachable_call_chain" {
		return result.Basis.Evidence
	}
	return nil
}

func domainCallee(pkg *packages.Package, call *ast.CallExpr, path, name string) bool {
	fn := typeutil.StaticCallee(pkg.TypesInfo, call)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == path && fn.Name() == name
}

func (s domainProgram) audited(binding protocol.Binding, sha, detail string) (protocol.Evidence, bool) {
	fn := s.declaration(binding)
	if fn.decl == nil {
		return protocol.Evidence{}, false
	}
	point, ok := s.point(fn, fn.decl.Pos(), detail)
	return point, ok && point.SHA256 == sha
}
