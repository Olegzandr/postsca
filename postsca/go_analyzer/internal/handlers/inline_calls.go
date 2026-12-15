package handlers

import (
	"cmp"
	"go/ast"
	"go/types"
	"maps"
	"path/filepath"
	"slices"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

type inlineReceipt struct {
	Operation    [3]string         `json:"operation"`
	Site         protocol.Evidence `json:"site"`
	CallerModule *inlineModule     `json:"caller_module,omitempty"`
	HostInput    *hostInput        `json:"host_input,omitempty"`
}

type inlineModule struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	File    string `json:"file"`
}

// An inline instance with machine code corroborates a source call even when
// the source walk stopped at an interface. It cannot establish runtime input.
func typedInlineCalls(s *program.Session, ops []protocol.Binding, all map[string]*packages.Package, blocked map[string]bool, image, control *executableInventory) []inlineReceipt {
	out := []inlineReceipt{}
	if len(image.inlineCalls) == 0 {
		return out
	}
	targets := map[*types.Func][3]string{}
	callers := map[string]bool{}
	for site := range image.inlineCalls {
		callers[site.caller] = true
	}
	for _, op := range ops {
		pkg := all[op.Package]
		if pkg == nil || pkg.Module == nil || pkg.Module.Replace != nil || blocked[op.Package] {
			continue
		}
		fn := resolveOperationSymbol(pkg, op).fn
		if fn != nil && fn.Pkg() == pkg.Types && fn.Signature().Recv() == nil && fn.Signature().TypeParams().Len() == 0 &&
			control.names[fn.FullName()] && ordinaryGoBody(pkg, fn) {
			targets[fn] = [3]string{op.Module, op.Package, op.Symbol}
		}
	}
	hostCallers := map[*types.Func][]*hostInput{}
	for _, path := range slices.Sorted(maps.Keys(all)) {
		pkg := all[path]
		if pkg.Module == nil || pkg.Module.Replace != nil || pkg.Name == "main" || blocked[path] {
			continue
		}
		authorities := map[*types.Func][]*hostAuthority{}
		for _, file := range pkg.Syntax {
			var owner *inlineModule
			if !pkg.Module.Main {
				filename := pkg.Fset.PositionFor(file.Pos(), false).Filename
				member, err := filepath.Rel(pkg.Module.Dir, filename)
				if pkg.Module.Dir == "" || pkg.Module.Version == "" || err != nil || !filepath.IsLocal(member) ||
					!slices.Contains(pkg.CompiledGoFiles, filename) {
					continue
				}
				owner = &inlineModule{pkg.Module.Path, pkg.Module.Version, filepath.ToSlash(member)}
			}
			for _, decl := range file.Decls {
				caller, ok := decl.(*ast.FuncDecl)
				if !ok || caller.Recv != nil || caller.Type.TypeParams != nil || caller.Body == nil {
					continue
				}
				name := path + "." + caller.Name.Name
				if !callers[name] {
					continue
				}
				if owner != nil {
					fn, ok := pkg.TypesInfo.Defs[caller.Name].(*types.Func)
					if !ok || !control.names[name] || !ordinaryGoBody(pkg, fn) {
						continue
					}
				}
				// DWARF carries the call line but need not carry its column.
				// Two calls of this target on one line cannot identify a site.
				seen := map[inlineCall]bool{}
				candidates := map[inlineCall]inlineReceipt{}
				ast.Inspect(caller.Body, func(n ast.Node) bool {
					if _, literal := n.(*ast.FuncLit); literal {
						return false
					}
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					fn := typeutil.StaticCallee(pkg.TypesInfo, call)
					op, requested := targets[fn]
					if !requested {
						return true
					}
					pos := pkg.Fset.PositionFor(call.Lparen, false)
					key := inlineCall{name, fn.FullName(), filepath.Clean(pos.Filename), pos.Line}
					if !image.inlineCalls[key] || pos != pkg.Fset.PositionFor(call.Lparen, true) {
						return true
					}
					if seen[key] {
						delete(candidates, key)
						return true
					}
					seen[key] = true
					point, err := s.Evidence(pkg.Fset, call.Lparen, "Typed call matched to an inlined instance in the selected executable")
					if err == nil {
						point.Function = name
						item := inlineReceipt{Operation: op, Site: point, CallerModule: owner}
						if hostConversion(op) && len(call.Args) == 1 {
							item.HostInput = describeHostInput(s, pkg, caller, call, nil)
						}
						candidates[key] = item
					}
					return true
				})
				for _, item := range candidates {
					out = append(out, item)
					if item.HostInput == nil {
						continue
					}
					owner := pkg.TypesInfo.Defs[caller.Name].(*types.Func)
					if item.HostInput.Parameter != nil {
						hostCallers[owner] = append(hostCallers[owner], item.HostInput)
					}
					if a := item.HostInput.Authority; a != nil {
						authorities[owner] = append(authorities[owner], a)
					}
				}
			}
		}
		addRequestHostCallers(s, pkg, authorities, image, control)
	}
	addHostCallers(s, all, hostCallers, image)
	slices.SortFunc(out, func(a, b inlineReceipt) int {
		return cmp.Or(cmp.Compare(a.Site.File, b.Site.File), cmp.Compare(a.Site.Line, b.Site.Line),
			cmp.Compare(a.Site.Column, b.Site.Column))
	})
	return out
}
