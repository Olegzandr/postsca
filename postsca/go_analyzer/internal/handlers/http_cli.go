package handlers

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"io"
	"path"
	"strconv"
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

type cliPath struct {
	top   *httpObject
	sets  map[*httpObject]*cliFlagSet
	proof []protocol.Evidence
}
type cliFlagSet struct {
	parsed   bool
	args     []string
	bindings map[string]httpValue
}

func (m *httpPath) cliState() *cliPath {
	if m.cli == nil {
		top := m.newObject("flags")
		m.cli = &cliPath{top: top, sets: map[*httpObject]*cliFlagSet{top: {}}}
	}
	return m.cli
}

func isFlagCommandLine(info *types.Info, e ast.Expr) bool {
	obj := pointerSlot(info, e)
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "flag" && obj.Name() == "CommandLine"
}

// Follow flag.CommandLine through a formal parameter into a private keyed
// field of the exact newly allocated object from initPointer.
func (m *httpPath) bindConstructorFlags(obj *httpObject, owner *httpFunction, call *ast.CallExpr, ctor *httpFunction, alloc token.Pos) {
	info := ctor.pkg.TypesInfo
	ast.Inspect(ctor.body, func(n ast.Node) bool {
		u, ok := n.(*ast.UnaryExpr)
		if !ok || u.Pos() != alloc || u.Op != token.AND {
			return true
		}
		lit, ok := ast.Unparen(u.X).(*ast.CompositeLit)
		if !ok {
			return false
		}
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			field, ok := info.Uses[key].(*types.Var)
			if !ok {
				continue
			}
			param := pointerSlot(info, kv.Value)
			params := ctor.fn.Signature().Params()
			for i := 0; i < params.Len(); i++ {
				p := params.At(i)
				if p != param || i >= len(call.Args) || !isFlagCommandLine(owner.pkg.TypesInfo, call.Args[i]) || !m.session.InitFlagFieldAt(field, kv.Colon) {
					continue
				}
				if obj.fields == nil {
					obj.fields = map[string]httpValue{}
				}
				obj.fields[key.Name] = httpValue{kind: "object", object: m.cliState().top}
			}
		}
		return false
	})
}

// An exec-form invocation gives a finite argv witness for this main. It does
// not establish that the image was built or that any process was started.
func (m *httpPath) dockerCommand() ([]string, protocol.Evidence, bool) {
	main := m.mainFunction
	if main == nil || len(main.pkg.GoFiles) == 0 {
		return nil, protocol.Evidence{}, false
	}
	file, data := m.session.Dockerfile()
	if file == "" {
		return nil, protocol.Evidence{}, false
	}
	var cmd, entry []string
	line, stage := 0, false
	for i, raw := range strings.Split(data, "\n") {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		if strings.HasSuffix(raw, "\\") || strings.Contains(raw, "<<") {
			return nil, protocol.Evidence{}, false
		}
		word := strings.Fields(raw)[0]
		switch strings.ToUpper(word) {
		case "FROM":
			cmd, entry, line, stage = nil, nil, 0, true
		case "CMD", "ENTRYPOINT":
			var argv []string
			if json.Unmarshal([]byte(strings.TrimSpace(raw[len(word):])), &argv) != nil || len(argv) == 0 {
				return nil, protocol.Evidence{}, false
			}
			if strings.EqualFold(word, "CMD") {
				cmd = argv
			} else {
				entry = argv
				cmd = nil
			}
			line = i + 1
		}
	}
	argv := append(entry, cmd...)
	bin := path.Base(main.pkg.PkgPath)
	if !stage || len(argv) < 2 || path.Base(argv[0]) != bin || strings.HasPrefix(argv[1], "-") || argv[1] == "" {
		return nil, protocol.Evidence{}, false
	}
	ev := protocol.Evidence{File: file, Line: line, Column: 1, Function: main.name, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(data))), Detail: fmt.Sprintf("Conditional CLI invocation for the selected main: argv=%q", argv)}
	return argv[1:], ev, true
}

func (m *httpPath) flagUsageAssignment(f *httpFrame, a *ast.AssignStmt) bool {
	if m.cli == nil || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return false
	}
	sel, ok := ast.Unparen(a.Lhs[0]).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Usage" {
		return false
	}
	if _, ok := a.Rhs[0].(*ast.FuncLit); !ok {
		return false
	}
	obj := m.expression(f, sel.X).object
	if obj == nil || m.cli.sets[obj] == nil {
		return false
	}
	obj.fields["Usage"] = m.expression(f, a.Rhs[0])
	return true
}

func (m *httpPath) flagDestination(f *httpFrame, e ast.Expr) (httpValue, bool) {
	addr, ok := ast.Unparen(e).(*ast.UnaryExpr)
	if !ok || addr.Op != token.AND {
		return httpValue{}, false
	}
	sel, ok := ast.Unparen(addr.X).(*ast.SelectorExpr)
	if !ok {
		return httpValue{}, false
	}
	selection := f.function.pkg.TypesInfo.Selections[sel]
	if selection == nil || len(selection.Index()) != 1 {
		return httpValue{}, false
	}
	base := m.expression(f, sel.X)
	if base.object == nil || !base.object.freshPointer {
		return httpValue{}, false
	}
	return httpValue{kind: "flag_destination", object: base.object, text: sel.Sel.Name}, true
}

func (m *httpPath) flagCall(f *httpFrame, site *ast.CallExpr, fn *httpFunction, args []httpValue) (httpValue, bool) {
	c := m.cliState()
	stop := func(why string) (httpValue, bool) { return m.stop(f.function, site.Pos(), why), true }
	set := c.sets[c.top]
	if fn.receiver != nil {
		set = c.sets[fn.receiver.object]
		if set == nil {
			return stop("This FlagSet is not bound to a known parser")
		}
	}
	switch fn.fn.Name() {
	case "NewFlagSet":
		if len(args) != 2 || args[0].kind != "text" || args[1].kind != "integer" {
			return stop("Unknown FlagSet construction")
		}
		o := m.newObject("flags")
		c.sets[o] = &cliFlagSet{bindings: map[string]httpValue{}}
		return httpValue{kind: "object", object: o}, true
	case "Parse":
		if set.parsed {
			return stop("Repeated parsing needs a separate argv state")
		}
		if fn.receiver == nil {
			argv, point, ok := m.dockerCommand()
			if !ok || !m.stableCLIInputs() {
				return stop("No verified positional argv for the selected main and default FlagSet")
			}
			set.args = argv
			c.proof = append(c.proof, point)
			m.startupEvidence = append(m.startupEvidence, point)
		} else {
			if len(args) != 1 || args[0].kind != "slice" || set.bindings == nil {
				return stop("Subcommand arguments or its FlagSet are unknown")
			}
			argv := []string{}
			for _, arg := range args[0].items {
				if arg.kind != "text" || arg.origin != "" {
					return stop("Unknown subcommand argument")
				}
				argv = append(argv, arg.text)
			}
			fs := flag.NewFlagSet("", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			fs.Usage = func() {}
			for name, dst := range set.bindings {
				defaultVal := dst.object.fields[dst.text]
				if defaultVal.kind != "integer" && defaultVal.kind != "text" {
					return stop("Flag destination type is unresolved")
				}
				fs.Func(name, "", func(raw string) error {
					value := defaultVal
					if value.kind == "integer" {
						bits := int(f.function.pkg.TypesSizes.Sizeof(types.Typ[types.Int]) * 8)
						n, err := strconv.ParseInt(raw, 0, bits)
						if err != nil {
							return err
						}
						raw = strconv.FormatInt(n, 10)
					}
					value.text = raw
					dst.object.fields[dst.text] = value
					return nil
				})
			}
			if err := fs.Parse(argv); err != nil {
				return stop("Subcommand FlagSet rejected argv: " + err.Error())
			}
			set.args = fs.Args()
		}
		set.parsed = true
		point := m.location(f.function, site.Pos(), fmt.Sprintf("Parsed argv on %s; remaining positional arguments %q", fn.fn.FullName(), set.args))
		c.proof = append(c.proof, point)
		m.startupEvidence = append(m.startupEvidence, point)
		return httpValue{kind: "nil"}, true
	case "NArg", "Arg", "Args":
		if !set.parsed {
			return stop("This FlagSet has no verified parse")
		}
		switch fn.fn.Name() {
		case "NArg":
			return httpValue{kind: "integer", text: strconv.Itoa(len(set.args))}, true
		case "Arg":
			if len(args) != 1 || args[0].kind != "integer" {
				return stop("Unknown positional index")
			}
			i, err := strconv.Atoi(args[0].text)
			if err != nil {
				return stop("Unknown positional index")
			}
			v := ""
			if i >= 0 && i < len(set.args) {
				v = set.args[i]
			}
			return httpValue{kind: "text", text: v, identity: true}, true
		default:
			v := httpValue{kind: "slice", sliceHeader: &sliceHeader{}}
			for _, a := range set.args {
				v.items = append(v.items, httpValue{kind: "text", text: a, identity: true})
			}
			return v, true
		}
	case "StringVar", "IntVar":
		if set.parsed || set.bindings == nil || len(args) != 4 || args[0].kind != "flag_destination" || args[1].kind != "text" || args[1].origin != "" || args[2].origin != "" {
			return stop("Flag registration has an unknown destination, name or default")
		}
		name := args[1].text
		if name == "" || strings.HasPrefix(name, "-") || strings.Contains(name, "=") || set.bindings[name].object != nil {
			return stop("Invalid or duplicate flag name")
		}
		dst := args[0]
		dst.object.fields[dst.text] = args[2]
		set.bindings[name] = dst
		return httpValue{}, true
	}
	return httpValue{}, false
}

// The standard flag and os packages establish these slots. Reject changes
// from selected Go modules, including addresses or aliases of os.Args.
func (m *httpPath) stableCLIInputs() bool {
	return stableCLIRead(m.packages, nil)
}

// An optional selected scalar read is on the proved entry path. Retain the
// existing global slot and alias checks for every other use.
func stableCLIRead(closure map[string]*packages.Package, selected *ast.IndexExpr) bool {
	for _, p := range closure {
		if p.Module == nil || p.TypesInfo == nil {
			continue
		}
		for _, name := range []string{"flag", "os"} {
			if selected != nil && name == "flag" {
				continue
			}
			dep := p.Imports[name]
			if dep == nil {
				continue
			}
			key := "CommandLine"
			if name == "os" {
				key = "Args"
			}
			obj := dep.Types.Scope().Lookup(key)
			for _, file := range p.Syntax {
				if slotCanChange(p.TypesInfo, file, obj, nil) {
					return false
				}
				if name != "os" {
					continue
				}
				allowed := map[*ast.Ident]bool{}
				safe := true
				ast.Inspect(file, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.IndexExpr:
						if pointerSlot(p.TypesInfo, x.X) == obj {
							val := p.TypesInfo.Types[x.Index].Value
							if x == selected || (val != nil && val.ExactString() == "0") {
								switch ref := ast.Unparen(x.X).(type) {
								case *ast.Ident:
									allowed[ref] = true
								case *ast.SelectorExpr:
									allowed[ref.Sel] = true
								}
							}
						}
					case *ast.Ident:
						if p.TypesInfo.Uses[x] == obj && !allowed[x] {
							safe = false
						}
					}
					return safe
				})
				if !safe {
					return false
				}
			}
		}
	}
	return true
}
