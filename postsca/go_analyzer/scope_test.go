package main

import (
	"go/ast"
	"go/types"
	"testing"

	"golang.org/x/tools/go/packages"
)

func TestOperationScopeRequiresAllCompiledSources(t *testing.T) {
	file := &ast.File{}
	pkg := &packages.Package{Syntax: []*ast.File{file}, CompiledGoFiles: []string{"main.go"}, TypesInfo: &types.Info{}}
	if !typedSourcesCoverPackage(pkg) {
		t.Fatal("complete typed source should be eligible")
	}
	pkg.OtherFiles = []string{"native.s"}
	if typedSourcesCoverPackage(pkg) {
		t.Fatal("assembly can hide calls")
	}
	pkg.OtherFiles = nil
	file.Decls = []ast.Decl{&ast.FuncDecl{Body: nil}}
	if typedSourcesCoverPackage(pkg) {
		t.Fatal("an external function body can hide calls")
	}
	file.Decls = nil
	pkg.CompiledGoFiles = append(pkg.CompiledGoFiles, "not-parsed.go")
	if typedSourcesCoverPackage(pkg) {
		t.Fatal("all selected sources must have typed syntax")
	}
}
