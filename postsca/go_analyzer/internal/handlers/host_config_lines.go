package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

// Configured file contents are an external input while the program is
// reading its list. Follow one line in that operation, without opening the
// user's file. Every hop selects the same value by Go object identity.
type hostFileSource struct {
	Kind     string              `json:"kind"`
	Setting  string              `json:"setting"`
	Evidence []protocol.Evidence `json:"evidence"`
	field    types.Object
}

type hostUse struct {
	fn   propertyFunction
	call *ast.CallExpr
}

type hostUses map[*types.Func][]hostUse

// Do not establish an ingress through a branch removed by this build or a
// statement which follows a terminating return in the same block.
func liveConfigUse(u hostUse) bool {
	live := true
	info := u.fn.pkg.TypesInfo
	for node := range ast.Preorder(u.fn.decl.Body) {
		if !live {
			break
		}
		switch n := node.(type) {
		case *ast.IfStmt:
			if n.Pos() > u.call.Pos() || n.End() < u.call.End() {
				continue
			}
			v := info.Types[n.Cond].Value
			if v == nil || v.Kind() != constant.Bool {
				continue
			}
			inThen := n.Body.Pos() < u.call.Pos() && u.call.End() < n.Body.End()
			inElse := n.Else != nil && n.Else.Pos() < u.call.Pos() && u.call.End() < n.Else.End()
			if inThen && !constant.BoolVal(v) || inElse && constant.BoolVal(v) {
				live = false
			}
		case *ast.BlockStmt:
			if n.Pos() > u.call.Pos() || n.End() < u.call.End() {
				continue
			}
			for _, st := range n.List {
				if st.End() >= u.call.Pos() {
					break
				}
				if _, ok := st.(*ast.ReturnStmt); ok {
					live = false
				}
			}
		}
	}
	return live
}

func hostUseIndex(defs map[*types.Func]propertyFunction, external ...*types.Func) hostUses {
	uses := hostUses{}
	for _, owner := range defs {
		ast.Inspect(owner.decl.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.CallExpr:
				callee := typeutil.StaticCallee(owner.pkg.TypesInfo, node)
				if _, exists := defs[callee]; callee != nil && (exists || slices.Contains(external, callee)) {
					if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
						if m := owner.pkg.TypesInfo.Selections[sel]; m != nil && m.Kind() == types.MethodExpr {
							return true
						}
					}
					uses[callee] = append(uses[callee], hostUse{owner, node})
				}
			}
			return true
		})
	}
	for _, sites := range uses {
		slices.SortFunc(sites, func(a, b hostUse) int {
			if order := strings.Compare(a.fn.fn.FullName(), b.fn.fn.FullName()); order != 0 {
				return order
			}
			return int(a.call.Pos() - b.call.Pos())
		})
	}
	return uses
}

func hostAssignedCall(stmt ast.Stmt) (*ast.AssignStmt, *ast.CallExpr) {
	a, ok := stmt.(*ast.AssignStmt)
	if !ok || len(a.Rhs) != 1 {
		return nil, nil
	}
	c, _ := ast.Unparen(a.Rhs[0]).(*ast.CallExpr)
	return a, c
}

func byteAtStart(info *types.Info, expr ast.Expr, obj types.Object) bool {
	idx, ok := ast.Unparen(expr).(*ast.IndexExpr)
	return ok && hostIdent(info, idx.X) == obj && hostZero(info, idx.Index)
}

func hostZero(info *types.Info, expr ast.Expr) bool {
	v := info.Types[expr].Value
	return v != nil && v.Kind() == constant.Int && constant.Sign(v) == 0
}

// Is rejecting this expression harmless to a nonempty line starting with prefix?
func rejectedLineMisses(fn propertyFunction, expr ast.Expr, line types.Object, prefix string) bool {
	info := fn.pkg.TypesInfo
	if hostEmptyTest(info, expr, line) {
		return true
	}
	if c, ok := ast.Unparen(expr).(*ast.CallExpr); ok && len(c.Args) == 2 &&
		domainCallee(fn.pkg, c, "strings", "HasPrefix") && hostIdent(info, c.Args[0]) == line {
		s, known := hostConstant(info, c.Args[1])
		return known && !strings.HasPrefix(prefix, s) && !strings.HasPrefix(s, prefix)
	}
	test, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if test.Op == token.LOR {
		return rejectedLineMisses(fn, test.X, line, prefix) && rejectedLineMisses(fn, test.Y, line, prefix)
	}
	if test.Op != token.EQL {
		return false
	}
	if c, ok := ast.Unparen(test.X).(*ast.CallExpr); ok && len(c.Args) == 1 &&
		hostIdent(info, c.Fun) == types.Universe.Lookup("len") && hostIdent(info, c.Args[0]) == line {
		return hostZero(info, test.Y)
	}
	v := info.Types[test.Y].Value
	return prefix != "" && byteAtStart(info, test.X, line) && v != nil && v.Kind() == constant.Int &&
		!constant.Compare(v, token.EQL, constant.MakeInt64(int64(prefix[0])))
}

func firstLineArgument(u hostUse, index int, prefix string) *int {
	if index >= len(u.call.Args) {
		return nil
	}
	param := hostParameter(u.fn, u.call.Args[index], u.call)
	if param == nil {
		return nil
	}
	obj := u.fn.fn.Signature().Params().At(*param)
	for _, st := range u.fn.decl.Body.List {
		if _, c := hostAssignedCall(st); c == u.call {
			return param
		}
		guard, ok := st.(*ast.IfStmt)
		if !ok || !hostRejects(guard) || !rejectedLineMisses(u.fn, guard.Cond, obj, prefix) {
			break
		}
	}
	return nil
}

func firstListElement(u hostUse, index int) *int {
	if index >= len(u.call.Args) {
		return nil
	}
	for _, st := range u.fn.decl.Body.List {
		if d, ok := st.(*ast.DeclStmt); ok {
			g, ok := d.Decl.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR || len(g.Specs) != 1 {
				return nil
			}
			v, ok := g.Specs[0].(*ast.ValueSpec)
			if !ok || len(v.Values) != 0 {
				return nil
			}
			continue
		}
		loop, ok := st.(*ast.RangeStmt)
		if !ok || loop.Tok != token.DEFINE || loop.Value == nil || len(loop.Body.List) == 0 ||
			hostIdent(u.fn.pkg.TypesInfo, loop.Value) != hostIdent(u.fn.pkg.TypesInfo, u.call.Args[index]) {
			return nil
		}
		guard, ok := loop.Body.List[0].(*ast.IfStmt)
		if !ok {
			return nil
		}
		if _, call := hostAssignedCall(guard.Init); call != u.call {
			return nil
		}
		return hostParameter(u.fn, loop.X, u.call)
	}
	return nil
}

// A slice forwarded by an API can be used as evidence only if the program
// actually supplies it from a configuration input below.
func forwardedConfigList(u hostUse, index int) *int {
	if index >= len(u.call.Args) {
		return nil
	}
	param := hostParameter(u.fn, u.call.Args[index], u.call)
	if param == nil {
		return nil
	}
	obj := u.fn.fn.Signature().Params().At(*param)
	for _, st := range u.fn.decl.Body.List {
		if ret, ok := st.(*ast.ReturnStmt); ok && len(ret.Results) == 1 && ast.Unparen(ret.Results[0]) == u.call {
			return param
		}
		for node := range ast.Preorder(st) {
			switch n := node.(type) {
			case *ast.ReturnStmt, *ast.BranchStmt, *ast.GoStmt, *ast.DeferStmt, *ast.FuncLit:
				return nil
			case *ast.Ident:
				if u.fn.pkg.TypesInfo.Uses[n] == obj {
					return nil
				}
			}
		}
	}
	return nil
}

func hostAppends(fn propertyFunction, st ast.Stmt, dst, item types.Object) bool {
	a, c := hostAssignedCall(st)
	if c == nil || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(c.Args) != 2 || !builtinAppend(fn.pkg.TypesInfo, c) || c.Ellipsis.IsValid() {
		return false
	}
	info := fn.pkg.TypesInfo
	return hostIdent(info, a.Lhs[0]) == dst && hostIdent(info, c.Args[0]) == dst && hostIdent(info, c.Args[1]) == item
}

// Recognize an append-only list assembled from ordinary text-file lines.
// The success branch must carry the bytes returned by the very same ReadFile.
func configReadLine(fn propertyFunction, prefix string) *ast.CallExpr {
	if fn.decl == nil || fn.fn.Signature().Params().Len() != 1 || len(fn.decl.Body.List) != 3 {
		return nil
	}
	info := fn.pkg.TypesInfo
	body := fn.decl.Body.List
	decl, ok := body[0].(*ast.DeclStmt)
	if !ok {
		return nil
	}
	g, ok := decl.Decl.(*ast.GenDecl)
	if !ok || g.Tok != token.VAR || len(g.Specs) != 1 {
		return nil
	}
	v, ok := g.Specs[0].(*ast.ValueSpec)
	if !ok || len(v.Names) != 1 || len(v.Values) != 0 {
		return nil
	}
	dst := info.Defs[v.Names[0]]
	if dst == nil || !types.Identical(dst.Type(), types.NewSlice(types.Typ[types.String])) {
		return nil
	}
	outer, ok := body[1].(*ast.RangeStmt)
	ret, returns := body[2].(*ast.ReturnStmt)
	if !ok || !returns || len(ret.Results) != 1 || hostIdent(info, ret.Results[0]) != dst ||
		outer.Tok != token.DEFINE || hostIdent(info, outer.X) != fn.fn.Signature().Params().At(0) || len(outer.Body.List) != 4 {
		return nil
	}
	items := outer.Body.List
	read, call := hostAssignedCall(items[0])
	if call == nil || read.Tok != token.DEFINE || len(read.Lhs) != 2 || !domainCallee(fn.pkg, call, "os", "ReadFile") ||
		len(call.Args) != 1 || hostIdent(info, call.Args[0]) != hostIdent(info, outer.Value) {
		return nil
	}
	guard, ok := items[1].(*ast.IfStmt)
	if !ok || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 || !hostAppends(fn, guard.Body.List[0], dst, hostIdent(info, outer.Value)) {
		return nil
	}
	bad, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || bad.Op != token.NEQ || hostIdent(info, bad.X) != hostIdent(info, read.Lhs[1]) || hostIdent(info, bad.Y) != types.Universe.Lookup("nil") {
		return nil
	}
	lines, split := hostAssignedCall(items[2])
	if split == nil || lines.Tok != token.DEFINE || len(lines.Lhs) != 1 || len(split.Args) != 2 || !domainCallee(fn.pkg, split, "strings", "Split") {
		return nil
	}
	sep, known := hostConstant(info, split.Args[1])
	cast, ok := ast.Unparen(split.Args[0]).(*ast.CallExpr)
	if !known || sep != "\n" || !ok || len(cast.Args) != 1 || hostIdent(info, cast.Fun) != types.Universe.Lookup("string") ||
		hostIdent(info, cast.Args[0]) != hostIdent(info, read.Lhs[0]) {
		return nil
	}
	loop, ok := items[3].(*ast.RangeStmt)
	if !ok || loop.Tok != token.DEFINE || hostIdent(info, loop.X) != hostIdent(info, lines.Lhs[0]) || len(loop.Body.List) != 3 {
		return nil
	}
	line := hostIdent(info, loop.Value)
	trim, c := hostAssignedCall(loop.Body.List[0])
	if line == nil || c == nil || trim.Tok != token.ASSIGN || len(trim.Lhs) != 1 || hostIdent(info, trim.Lhs[0]) != line ||
		len(c.Args) != 1 || !domainCallee(fn.pkg, c, "strings", "TrimSpace") || hostIdent(info, c.Args[0]) != line {
		return nil
	}
	skip, ok := loop.Body.List[1].(*ast.IfStmt)
	if !ok || skip.Init != nil || skip.Else != nil || len(skip.Body.List) != 1 || !rejectedLineMisses(fn, skip.Cond, line, prefix) {
		return nil
	}
	cont, ok := skip.Body.List[0].(*ast.BranchStmt)
	if !ok || cont.Tok != token.CONTINUE || cont.Label != nil || !hostAppends(fn, loop.Body.List[2], dst, line) {
		return nil
	}
	return call
}

func fileListFeeder(s *program.Session, u hostUse, index int, defs map[*types.Func]propertyFunction, prefix string) *hostFileSource {
	if index >= len(u.call.Args) {
		return nil
	}
	info := u.fn.pkg.TypesInfo
	list := hostIdent(info, u.call.Args[index])
	stmts := u.fn.decl.Body.List
	for i, st := range stmts {
		if _, target := hostAssignedCall(st); i == 0 || target != u.call {
			continue
		}
		a, load := hostAssignedCall(stmts[i-1])
		if load == nil || a.Tok != token.DEFINE || len(a.Lhs) != 1 || list == nil || hostIdent(info, a.Lhs[0]) != list || len(load.Args) != 1 {
			continue
		}
		sel, ok := ast.Unparen(load.Args[0]).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		field := info.Selections[sel]
		if field == nil || field.Kind() != types.FieldVal || len(field.Index()) != 1 || !types.Identical(field.Type(), types.NewSlice(types.Typ[types.String])) {
			continue
		}
		receiver := u.fn.fn.Signature().Recv()
		if receiver == nil || hostIdent(info, sel.X) != receiver {
			continue
		}
		typ := receiver.Type()
		if p, ok := typ.(*types.Pointer); ok {
			typ = p.Elem()
		}
		config, ok := typ.Underlying().(*types.Struct)
		if !ok {
			continue
		}
		tag := strings.Split(reflect.StructTag(config.Tag(field.Index()[0])).Get("yaml"), ",")[0]
		if tag == "" || tag == "-" || !field.Obj().Exported() {
			continue
		}
		// In this method the file list must come from the incoming setting.
		// Reject reassignment, a guard on this field, and a call that receives
		// the entire receiver before we open the file list.
		otherFields := map[*ast.Ident]bool{}
		fresh := true
		for node := range ast.Preorder(u.fn.decl.Body) {
			if node.Pos() >= stmts[i-1].Pos() {
				continue
			}
			switch n := node.(type) {
			case *ast.SelectorExpr:
				other := info.Selections[n]
				if id, ok := ast.Unparen(n.X).(*ast.Ident); ok && other != nil && other.Kind() == types.FieldVal && other.Obj() != field.Obj() {
					otherFields[id] = true
				}
			case *ast.Ident:
				if info.Uses[n] == receiver && !otherFields[n] {
					fresh = false
				}
			}
		}
		if !fresh {
			continue
		}
		loader := defs[typeutil.StaticCallee(info, load)]
		read := configReadLine(loader, prefix)
		if read == nil {
			continue
		}
		disk, ok1 := hostPoint(s, loader, read.Lparen, "External configuration file contents enter the checked line reader")
		setting, ok2 := hostPoint(s, u.fn, load.Lparen, "The selected configuration field supplies the list of file paths")
		pass, ok3 := hostPoint(s, u.fn, u.call.Lparen, "The same returned list goes directly to the configuration parser")
		if ok1 && ok2 && ok3 {
			return &hostFileSource{"configured_text_file", tag, []protocol.Evidence{disk, setting, pass}, field.Obj()}
		}
	}
	return nil
}

// A struct tag by itself does not make an application setting externally
// selectable. Follow the receiver back to the configuration object produced
// by the application's file decoder, through calls made by the selected main.
func (g hostUses) onMainPath(fn *types.Func, depth int) bool {
	if fn.Pkg().Name() == "main" && fn.Name() == "main" && fn.Signature().Recv() == nil {
		return true
	}
	if depth == 0 {
		return false
	}
	for _, u := range g[fn] {
		if liveConfigUse(u) && g.onMainPath(u.fn.fn, depth-1) {
			return true
		}
	}
	return false
}

func decodedConfig(fn propertyFunction, obj types.Object) bool {
	if fn.decl == nil || obj == nil {
		return false
	}
	info := fn.pkg.TypesInfo
	var data types.Object
	for _, st := range fn.decl.Body.List {
		a, c := hostAssignedCall(st)
		if c == nil {
			continue
		}
		if len(a.Lhs) == 2 && a.Tok == token.DEFINE && len(c.Args) == 1 && domainCallee(fn.pkg, c, "os", "ReadFile") {
			data = hostIdent(info, a.Lhs[0])
			continue
		}
		if data != nil && len(c.Args) == 2 && (domainCallee(fn.pkg, c, "gopkg.in/yaml.v3", "Unmarshal") ||
			domainCallee(fn.pkg, c, "go.yaml.in/yaml/v3", "Unmarshal")) && hostIdent(info, c.Args[0]) == data && hostIdent(info, c.Args[1]) == obj {
			return true
		}
	}
	return false
}

func configurationFactory(s *program.Session, fn propertyFunction, defs map[*types.Func]propertyFunction) (protocol.Evidence, bool) {
	if fn.decl == nil || fn.fn.Signature().Results().Len() == 0 {
		return protocol.Evidence{}, false
	}
	conf := fn.fn.Signature().Results().At(0)
	if conf.Name() == "" {
		return protocol.Evidence{}, false
	}
	for _, st := range fn.decl.Body.List {
		_, c := hostAssignedCall(st)
		if c == nil {
			continue
		}
		decoder := defs[typeutil.StaticCallee(fn.pkg.TypesInfo, c)]
		if decoder.decl == nil {
			continue
		}
		for i, arg := range c.Args {
			if i >= decoder.fn.Signature().Params().Len() || hostIdent(fn.pkg.TypesInfo, arg) != conf ||
				!decodedConfig(decoder, decoder.fn.Signature().Params().At(i)) {
				continue
			}
			last, ok := fn.decl.Body.List[len(fn.decl.Body.List)-1].(*ast.ReturnStmt)
			if !ok || len(last.Results) == 0 || hostIdent(fn.pkg.TypesInfo, last.Results[0]) != conf || !hostVariableUnchanged(fn, conf, c.End(), last) {
				continue
			}
			return hostPoint(s, fn, c.Lparen, "A file decoder populates the same configuration object that the program returns")
		}
	}
	return protocol.Evidence{}, false
}

// A caller may use other settings before forwarding the configuration. An
// override, guard on the chosen list, escaped pointer, or unknown mutator
// prevents us from treating this particular list as supplied by the decoder.
func preservedConfigField(fn propertyFunction, obj, field types.Object, from, until token.Pos, defs map[*types.Func]propertyFunction, depth int) bool {
	if fn.decl == nil || depth == 0 {
		return false
	}
	info := fn.pkg.TypesInfo
	allowed := map[*ast.Ident]bool{}
	for node := range ast.Preorder(fn.decl.Body) {
		if node.Pos() < from || node.Pos() >= until {
			continue
		}
		switch n := node.(type) {
		case *ast.SelectorExpr:
			if id, ok := ast.Unparen(n.X).(*ast.Ident); ok && info.ObjectOf(id) == obj {
				m := info.Selections[n]
				if m != nil && m.Kind() == types.FieldVal && m.Obj() != field {
					allowed[id] = true
				}
			}
		case *ast.BinaryExpr:
			if n.Op == token.EQL || n.Op == token.NEQ {
				if hostIdent(info, n.Y) == types.Universe.Lookup("nil") {
					if id, ok := n.X.(*ast.Ident); ok {
						allowed[id] = true
					}
				}
				if hostIdent(info, n.X) == types.Universe.Lookup("nil") {
					if id, ok := n.Y.(*ast.Ident); ok {
						allowed[id] = true
					}
				}
			}
		case *ast.CallExpr:
			callee := defs[typeutil.StaticCallee(info, n)]
			if callee.decl == nil {
				continue
			}
			check := func(expr ast.Expr, formal types.Object) bool {
				id, ok := ast.Unparen(expr).(*ast.Ident)
				if !ok || info.ObjectOf(id) != obj {
					return true
				}
				if formal == nil || !preservedConfigField(callee, formal, field, callee.decl.Body.Pos(), callee.decl.Body.End(), defs, depth-1) {
					return false
				}
				allowed[id] = true
				return true
			}
			if sel, ok := ast.Unparen(n.Fun).(*ast.SelectorExpr); ok && callee.fn.Signature().Recv() != nil && !check(sel.X, callee.fn.Signature().Recv()) {
				return false
			}
			for i, arg := range n.Args {
				if i < callee.fn.Signature().Params().Len() && !check(arg, callee.fn.Signature().Params().At(i)) {
					return false
				}
			}
		case *ast.Ident:
			if info.Uses[n] == obj && !allowed[n] {
				return false
			}
		}
	}
	return true
}

func (g hostUses) configuredReceiver(s *program.Session, fn propertyFunction, slot, depth int, field types.Object, defs map[*types.Func]propertyFunction) (protocol.Evidence, bool) {
	if depth == 0 {
		return protocol.Evidence{}, false
	}
	for _, u := range g[fn.fn] {
		if !liveConfigUse(u) {
			continue
		}
		var exp ast.Expr
		if slot < 0 {
			method, ok := ast.Unparen(u.call.Fun).(*ast.SelectorExpr)
			if !ok {
				continue
			}
			exp = method.X
		} else if slot < len(u.call.Args) {
			exp = u.call.Args[slot]
		} else {
			continue
		}
		obj := hostIdent(u.fn.pkg.TypesInfo, exp)
		if obj == nil {
			continue
		}
		if q := hostParameter(u.fn, exp, u.call); q != nil && preservedConfigField(u.fn, obj, field, u.fn.decl.Body.Pos(), u.call.Pos(), defs, 4) {
			if pt, ok := g.configuredReceiver(s, u.fn, *q, depth-1, field, defs); ok {
				return pt, true
			}
		}
		for _, st := range u.fn.decl.Body.List {
			a, c := hostAssignedCall(st)
			if c == nil || st.End() >= u.call.Pos() || a.Tok != token.DEFINE || len(a.Lhs) == 0 || hostIdent(u.fn.pkg.TypesInfo, a.Lhs[0]) != obj ||
				!hostVariableUnchanged(u.fn, obj, st.End(), u.call) || !preservedConfigField(u.fn, obj, field, st.End(), u.call.Pos(), defs, 4) {
				continue
			}
			if pt, ok := configurationFactory(s, defs[typeutil.StaticCallee(u.fn.pkg.TypesInfo, c)], defs); ok && g.onMainPath(u.fn.fn, 3) {
				return pt, true
			}
		}
	}
	return protocol.Evidence{}, false
}

func (g hostUses) configuredInput(s *program.Session, fn propertyFunction, rule hostLocalRule, defs map[*types.Func]propertyFunction) *hostFileSource {
	if !preservesDNSField(&rule) {
		return nil
	}
	prefix := rule.Framing.Prefix
	if strings.TrimSpace(prefix) != prefix || strings.ContainsAny(prefix+rule.Framing.End, "\x00\r\n") {
		return nil
	}
	for _, line := range g[fn.fn] {
		str := firstLineArgument(line, rule.Framing.SourceParam, prefix)
		if str == nil {
			continue
		}
		for _, loop := range g[line.fn.fn] {
			lines := firstListElement(loop, *str)
			if lines == nil {
				continue
			}
			for _, api := range g[loop.fn.fn] {
				input := forwardedConfigList(api, *lines)
				if input == nil {
					continue
				}
				for _, feed := range g[api.fn.fn] {
					src := fileListFeeder(s, feed, *input, defs, prefix)
					if src == nil {
						continue
					}
					origin, ok := g.configuredReceiver(s, feed.fn, -1, 6, src.field, defs)
					if !ok {
						continue
					}
					src.Evidence = append([]protocol.Evidence{origin}, src.Evidence...)
					for _, hop := range []hostUse{api, loop, line} {
						point, ok := hostPoint(s, hop.fn, hop.call.Lparen, "Typed forwarding of the configuration list or its first line")
						if !ok {
							return nil
						}
						src.Evidence = append(src.Evidence, point)
					}
					return src
				}
			}
		}
	}
	return nil
}
