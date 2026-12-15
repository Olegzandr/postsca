package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

// Return source locations for one chain of direct calls from a named route
// callback. Registration, branch feasibility and dispatch are not assumed.
// Only add these locations to an already inconclusive result.
func httpRouteSites(ctx context.Context, session *program.Session, all map[string]*packages.Package, target *types.Func, req protocol.ConditionRequest) []protocol.Evidence {
	type edge struct {
		caller, callee *types.Func
		pos            token.Pos
	}
	callers := map[*types.Func][]edge{}
	var routes []edge
	// A direct cross-package call requires an import in the chosen build.
	importsTarget := map[*packages.Package]bool{}
	var canCallTarget func(*packages.Package) bool
	canCallTarget = func(p *packages.Package) bool {
		if found, ok := importsTarget[p]; ok {
			return found
		}
		found := p.Types == target.Pkg()
		importsTarget[p] = false
		for _, dep := range p.Imports {
			if found || canCallTarget(dep) {
				found = true
				break
			}
		}
		importsTarget[p] = found
		return found
	}
	for _, path := range slices.Sorted(maps.Keys(all)) {
		p := all[path]
		if p.TypesInfo == nil || p.IllTyped || p.Module == nil || !canCallTarget(p) {
			continue
		}
		for _, file := range p.Syntax {
			for _, decl := range file.Decls {
				f, ok := decl.(*ast.FuncDecl)
				if !ok || f.Body == nil {
					continue
				}
				caller, ok := p.TypesInfo.Defs[f.Name].(*types.Func)
				if !ok {
					continue
				}
				ast.Inspect(f.Body, func(n ast.Node) bool {
					if _, nested := n.(*ast.FuncLit); nested {
						return false
					}
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					fn := typeutil.StaticCallee(p.TypesInfo, call)
					if fn == nil {
						return true
					}
					fn = fn.Origin()
					callers[fn] = append(callers[fn], edge{caller, fn, call.Lparen})
					if p.Module.Main && len(call.Args) == 2 && fn.Name() == "HandleFunc" {
						switch fn.FullName() {
						case "net/http.HandleFunc", "(*net/http.ServeMux).HandleFunc", "(*github.com/gorilla/mux.Router).HandleFunc":
							if id, ok := ast.Unparen(call.Args[1]).(*ast.Ident); ok {
								if cb, ok := p.TypesInfo.Uses[id].(*types.Func); ok {
									routes = append(routes, edge{caller, cb, call.Lparen})
								}
							}
						}
					}
					return true
				})
			}
		}
	}
	target = target.Origin()
	next := map[*types.Func]edge{target: {}}
	queue := []*types.Func{target}
	for len(queue) > 0 {
		fn := queue[0]
		queue = queue[1:]
		for _, e := range callers[fn] {
			if _, seen := next[e.caller]; !seen {
				next[e.caller] = e
				queue = append(queue, e.caller)
			}
		}
	}
	var points []protocol.Evidence
	checked := map[*types.Func]bool{}
	for _, route := range routes {
		if _, leadsToTarget := next[route.callee]; !leadsToTarget {
			continue
		}
		if !checked[route.callee] {
			// Preserve the original representative chain as a source observation.
			if len(points) == 0 {
				detail := "HTTP registration site names this callback: "
				for e := route; ; e = next[e.callee] {
					p := all[e.caller.Pkg().Path()]
					ev, err := session.Evidence(p.Fset, e.pos, detail+e.callee.FullName()+". Execution of this path is unverified.")
					if err != nil {
						return nil
					}
					ev.Function = e.caller.FullName()
					points = append(points, ev)
					if e.callee == target {
						break
					}
					detail = "Direct typed call in the callback chain: "
				}
			}
			checked[route.callee] = true
			if ctx.Err() != nil {
				break
			}
			points = append(points, callbackEntryResult(ctx, session, all, req, route.callee, target)...)
		}
	}
	return points
}

// Probe the callback under the explicit premise that a request was delivered.
// No globals, startup decisions or request values are imported. A local hit is
// evidence about the declaration only, not about dispatch or a particular argument.
func callbackEntryResult(ctx context.Context, session *program.Session, all map[string]*packages.Package, req protocol.ConditionRequest, callback, target *types.Func) []protocol.Evidence {
	search := reachSearch{ctx: ctx, session: session, packages: all, request: req, target: target,
		active: map[*types.Func]bool{}, completed: map[*types.Func]bool{}}
	entry := search.location(all[callback.Pkg().Path()], callback, callback.Pos(), "Conditional handler entry: assume request delivery to this callback; startup is outside this check")
	if search.answer != nil {
		return nil
	}
	search.chain = []protocol.Evidence{entry}
	search.enter(callback)
	end := entry
	if search.answer == nil {
		end.Detail = "Handler-entry check: the inspected direct path returned before the target"
	} else {
		ev := search.answer.Basis.Evidence
		if len(ev) > 0 {
			end = ev[len(ev)-1]
		}
		switch search.answer.Status {
		case "TRUE":
			end.Detail = "Handler-entry check: reached the target declaration conditional on delivery; argument constraints require separate evidence"
		default:
			end.Detail = fmt.Sprintf("Handler-entry check: %s (%s)", search.answer.Status, search.answer.Basis.Reason)
		}
	}
	return []protocol.Evidence{entry, end}
}
