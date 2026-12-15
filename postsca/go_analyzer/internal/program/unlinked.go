package program

import (
	"context"
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// UnlinkedFunction locates an ordinary package-level declaration without
// type-checking optional dependencies outside the executable's module graph.
// The caller verifies graph absence. A selector alias is not a declaration.
func (s *Session) UnlinkedFunction(ctx context.Context, b protocol.Binding, allowMain bool) *protocol.Evidence {
	if !token.IsIdentifier(b.Symbol) || b.Symbol == "init" || b.Symbol == "main" || b.Symbol == "_" {
		return nil
	}
	cfg := &packages.Config{Context: ctx, Dir: s.ref.Directory, Mode: packages.NeedName | packages.NeedFiles | packages.NeedModule}
	if len(s.ref.Tags) > 0 {
		cfg.BuildFlags = []string{"-tags=" + strings.Join(s.ref.Tags, ",")}
	}
	pkgs, err := packages.Load(cfg, b.Package)
	if err != nil || len(pkgs) != 1 {
		return nil
	}
	p := pkgs[0]
	if len(p.Errors) != 0 || p.PkgPath != b.Package || p.Module == nil || p.Module.Path != b.Module ||
		p.Module.Replace != nil || p.Module.Dir == "" || (p.Module.Main && !allowMain) ||
		len(p.OtherFiles) > 0 || len(p.GoFiles) == 0 {
		return nil
	}
	if b.Package != b.Module && !strings.HasPrefix(b.Package, b.Module+"/") {
		return nil
	}
	sub := strings.TrimPrefix(strings.TrimPrefix(b.Package, b.Module), "/")
	dir := filepath.Join(p.Module.Dir, filepath.FromSlash(sub))
	fset := token.NewFileSet()
	var found *ast.FuncDecl
	for _, path := range p.GoFiles {
		if ctx.Err() != nil || filepath.Dir(path) != dir {
			return nil
		}
		file, err := s.parseFile(fset, path, nil)
		if err != nil || file.Name.Name != p.Name {
			return nil
		}
		for _, imp := range file.Imports {
			if imp.Path.Value == `"C"` {
				return nil
			}
		}
		for _, group := range file.Comments {
			for _, comment := range group.List {
				if strings.HasPrefix(comment.Text, "//go:linkname") || strings.HasPrefix(comment.Text, "//go:wasmexport") {
					return nil
				}
			}
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != b.Symbol {
				continue
			}
			if found != nil || fn.Body == nil || fn.Type.TypeParams != nil {
				return nil
			}
			found = fn
		}
	}
	if found == nil {
		return nil
	}
	ev, err := s.Evidence(fset, found.Name.Pos(), "Ordinary Go function body in the build-selected files of the unlinked package")
	if err != nil {
		return nil
	}
	ev.Function = b.Package + "." + b.Symbol
	return &ev
}
