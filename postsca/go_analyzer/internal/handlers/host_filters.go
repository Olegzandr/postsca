package handlers

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"
	"unicode/utf8"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

// Each rule describes one filter or projection on this caller edge. Other
// callers, the upstream source and the feasibility of the path are separate.
type hostLocalRule struct {
	Kind          string              `json:"kind"`
	WhenFalse     string              `json:"when_false,omitempty"`
	MaxRune       *int64              `json:"max_rune,omitempty"`
	Separator     string              `json:"separator,omitempty"`
	TrimPrefix    string              `json:"trim_prefix,omitempty"`
	SkipEmpty     bool                `json:"skip_empty,omitempty"`
	LineParameter *int                `json:"line_parameter,omitempty"`
	Framing       *hostFraming        `json:"framing,omitempty"`
	Callback      string              `json:"callback,omitempty"`
	StopBytes     []int               `json:"stop_bytes,omitempty"`
	Evidence      []protocol.Evidence `json:"evidence"`
}

// A caller can choose the first nonempty field at this particular parser
// boundary, subject to the separators and prefix removal. This is a local
// grammar; the source supplying the entire configuration line is separate.
type hostFraming struct {
	Prefix      string `json:"prefix"`
	End         string `json:"end"`
	SourceParam int    `json:"source_parameter"`
}

func hostIdent(info *types.Info, expr ast.Expr) types.Object {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return nil
	}
	return info.ObjectOf(id)
}

func hostLocalRules(s *program.Session, fn propertyFunction, call *ast.CallExpr, arg ast.Expr, defs map[*types.Func]propertyFunction) []hostLocalRule {
	info := fn.pkg.TypesInfo
	value := hostIdent(info, arg)
	if value == nil || value.Type().Underlying() != types.Typ[types.String] {
		return nil
	}
	for node := range ast.Preorder(fn.decl.Body) {
		if branch, ok := node.(*ast.BranchStmt); ok && branch.Tok == token.GOTO {
			return nil
		}
	}
	var rules []hostLocalRule
	for _, stmt := range fn.decl.Body.List {
		if stmt.Pos() >= call.Pos() {
			break
		}
		switch st := stmt.(type) {
		case *ast.IfStmt:
			if st.End() < call.Pos() && hostVariableUnchanged(fn, value, st.Pos(), call) {
				if rule := hostRuneGuard(s, fn, st, value, defs); rule != nil {
					rules = append(rules, *rule)
				}
			}
		case *ast.RangeStmt:
			if call.Pos() > st.Body.Pos() && call.End() < st.Body.End() {
				if rule := hostTokenField(s, fn, st, call, value); rule != nil {
					rules = append(rules, *rule)
				}
			}
		}
	}
	return rules
}

// Recognize the complete predicate for a code-point limit. A second check,
// different variable, or return other than the required boolean invalidates it.
func hostRuneLimit(fn propertyFunction, loop *ast.RangeStmt, input types.Object, predicate bool) (int64, bool) {
	info := fn.pkg.TypesInfo
	if loop.Tok != token.DEFINE || loop.Value == nil || hostIdent(info, loop.X) != input || len(loop.Body.List) != 1 {
		return 0, false
	}
	guard, ok := loop.Body.List[0].(*ast.IfStmt)
	if !ok || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 {
		return 0, false
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if !ok || predicate && (len(ret.Results) != 1 || !hostBool(info, ret.Results[0], false)) {
		return 0, false
	}
	test, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	runeVar := hostIdent(info, loop.Value)
	if !ok || runeVar == nil || (test.Op != token.GTR && test.Op != token.GEQ) || hostIdent(info, test.X) != runeVar {
		return 0, false
	}
	v := info.Types[test.Y].Value
	if v == nil || v.Kind() != constant.Int {
		return 0, false
	}
	max, fits := constant.Int64Val(v)
	if !fits || max < 0 || max > utf8.MaxRune {
		return 0, false
	}
	if test.Op == token.GEQ {
		max--
	}
	return max, max >= 0
}

func hostBool(info *types.Info, expr ast.Expr, want bool) bool {
	v := info.Types[expr].Value
	return v != nil && v.Kind() == constant.Bool && constant.BoolVal(v) == want
}

func hostNegated(expr ast.Expr) ast.Expr {
	if n, ok := ast.Unparen(expr).(*ast.UnaryExpr); ok && n.Op == token.NOT {
		return ast.Unparen(n.X)
	}
	return nil
}

func hostRuneGuard(s *program.Session, fn propertyFunction, guard *ast.IfStmt, input types.Object, defs map[*types.Func]propertyFunction) *hostLocalRule {
	if guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 {
		return nil
	}
	info := fn.pkg.TypesInfo
	switchExpr := hostNegated(guard.Cond)
	testFn := fn
	loop, inline := guard.Body.List[0].(*ast.RangeStmt)
	if !inline {
		if _, ok := guard.Body.List[0].(*ast.ReturnStmt); !ok {
			return nil
		}
		both, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
		if !ok || both.Op != token.LAND {
			return nil
		}
		test, ok := hostNegated(both.X).(*ast.CallExpr)
		switchExpr = hostNegated(both.Y)
		if !ok {
			test, ok = hostNegated(both.Y).(*ast.CallExpr)
			switchExpr = hostNegated(both.X)
		}
		if !ok || len(test.Args) != 1 || hostIdent(info, test.Args[0]) != input {
			return nil
		}
		testFn = defs[typeutil.StaticCallee(info, test)]
		if testFn.decl == nil || testFn.fn.Signature().Recv() != nil || testFn.fn.Signature().Params().Len() != 1 ||
			testFn.fn.Signature().Results().Len() != 1 || testFn.fn.Signature().Results().At(0).Type() != types.Typ[types.Bool] ||
			len(testFn.decl.Body.List) != 2 {
			return nil
		}
		loop, ok = testFn.decl.Body.List[0].(*ast.RangeStmt)
		last, returns := testFn.decl.Body.List[1].(*ast.ReturnStmt)
		if !ok || !returns || len(last.Results) != 1 || !hostBool(testFn.pkg.TypesInfo, last.Results[0], true) {
			return nil
		}
		input = testFn.fn.Signature().Params().At(0)
	}
	field, ok := switchExpr.(*ast.SelectorExpr)
	if !ok || info.Selections[field] == nil || info.Selections[field].Kind() != types.FieldVal ||
		info.TypeOf(field).Underlying() != types.Typ[types.Bool] {
		return nil
	}
	max, ok := hostRuneLimit(testFn, loop, input, !inline)
	if !ok {
		return nil
	}
	start, ok1 := hostPoint(s, fn, guard.Pos(), "This flag controls a character filter on the caller's unchanged string")
	limit, ok2 := hostPoint(s, testFn, loop.Pos(), "Each input rune is compared with the build-selected constant")
	if !ok1 || !ok2 {
		return nil
	}
	return &hostLocalRule{Kind: "conditional_rune_limit", WhenFalse: types.ExprString(field), MaxRune: &max,
		Evidence: []protocol.Evidence{start, limit}}
}

// Track a field of a delimited string through range and, optionally,
// TrimPrefix. The raw token and the resulting field can differ in emptiness.
func hostTokenField(s *program.Session, fn propertyFunction, loop *ast.RangeStmt, at *ast.CallExpr, input types.Object) *hostLocalRule {
	info := fn.pkg.TypesInfo
	split, ok := ast.Unparen(loop.X).(*ast.CallExpr)
	if loop.Tok != token.DEFINE || !ok || len(split.Args) != 2 || !domainCallee(fn.pkg, split, "strings", "Split") {
		return nil
	}
	sep, known := hostConstant(info, split.Args[1])
	tokenVar := hostIdent(info, loop.Value)
	if !known || len(sep) > 16 || tokenVar == nil || !hostVariableUnchanged(fn, tokenVar, loop.Body.Pos(), at) {
		return nil
	}
	point, ok := hostPoint(s, fn, split.Lparen, "Source of the selected string field in this caller")
	if !ok {
		return nil
	}
	rule := &hostLocalRule{Kind: "delimited_field", Separator: sep, Evidence: []protocol.Evidence{point}}
	rule.LineParameter = hostSectionParameter(fn, split)
	found := input == tokenVar
	for _, stmt := range loop.Body.List {
		if stmt.End() >= at.Pos() {
			break
		}
		switch st := stmt.(type) {
		case *ast.IfStmt:
			test, ok := ast.Unparen(st.Cond).(*ast.BinaryExpr)
			if st.Init != nil || st.Else != nil || !ok || test.Op != token.EQL ||
				hostIdent(info, test.X) != tokenVar || len(st.Body.List) == 0 {
				continue
			}
			lit := info.Types[test.Y].Value
			jump, ok := st.Body.List[len(st.Body.List)-1].(*ast.BranchStmt)
			if lit != nil && lit.Kind() == constant.String && constant.StringVal(lit) == "" &&
				ok && jump.Tok == token.CONTINUE && jump.Label == nil {
				rule.SkipEmpty = true
			}
		case *ast.AssignStmt:
			if st.Tok != token.DEFINE || len(st.Lhs) != 1 || len(st.Rhs) != 1 || hostIdent(info, st.Lhs[0]) != input ||
				!hostVariableUnchanged(fn, input, st.End(), at) {
				continue
			}
			trim, ok := ast.Unparen(st.Rhs[0]).(*ast.CallExpr)
			if !ok || len(trim.Args) != 2 || !domainCallee(fn.pkg, trim, "strings", "TrimPrefix") || hostIdent(info, trim.Args[0]) != tokenVar {
				continue
			}
			prefix, known := hostConstant(info, trim.Args[1])
			if !known || len(prefix) > 16 {
				continue
			}
			where, ok := hostPoint(s, fn, trim.Lparen, "The selected prefix is removed once before this field is passed on")
			if !ok {
				return nil
			}
			rule.TrimPrefix = prefix
			rule.Evidence = append(rule.Evidence, where)
			found = true
		}
	}
	if !found {
		return nil
	}
	if rule.LineParameter != nil {
		rule.Framing = hostFieldFraming(fn, loop, split, at, tokenVar, rule)
	}
	return rule
}

func hostFieldFraming(fn propertyFunction, loop *ast.RangeStmt, split, at *ast.CallExpr, raw types.Object, rule *hostLocalRule) *hostFraming {
	// Prove the fall-through path from the string parameter. Any intervening
	// check, initializer or rewritten variable leaves only the field projection.
	info := fn.pkg.TypesInfo
	stmts := fn.decl.Body.List
	if len(stmts) < 4 || stmts[3] != loop || len(loop.Body.List) < 3 || rule.TrimPrefix == "" || !rule.SkipEmpty {
		return nil
	}
	leading, ok1 := stmts[0].(*ast.IfStmt)
	a, ok2 := stmts[1].(*ast.AssignStmt)
	ending, ok3 := stmts[2].(*ast.IfStmt)
	if !ok1 || !ok2 || !ok3 || !hostRejects(leading) || !hostRejects(ending) ||
		a.Tok != token.DEFINE || len(a.Lhs) != 3 || len(a.Rhs) != 1 {
		return nil
	}
	prefixCall, ok := hostNegated(leading.Cond).(*ast.CallExpr)
	if !ok || len(prefixCall.Args) != 2 || !domainCallee(fn.pkg, prefixCall, "strings", "HasPrefix") {
		return nil
	}
	param := fn.fn.Signature().Params().At(*rule.LineParameter)
	prefix, known := hostConstant(info, prefixCall.Args[1])
	if !known || len(prefix) > 32 || hostIdent(info, prefixCall.Args[0]) != param {
		return nil
	}
	cut, ok := ast.Unparen(a.Rhs[0]).(*ast.CallExpr)
	if !ok || len(cut.Args) != 2 || !domainCallee(fn.pkg, cut, "strings", "Cut") ||
		hostIdent(info, a.Lhs[0]) != hostIdent(info, split.Args[0]) {
		return nil
	}
	remainder, ok := ast.Unparen(cut.Args[0]).(*ast.SliceExpr)
	if !ok || hostIdent(info, remainder.X) != param || remainder.High != nil || remainder.Slice3 || remainder.Low == nil {
		return nil
	}
	n := info.Types[remainder.Low].Value
	end, known := hostConstant(info, cut.Args[1])
	if !known || len(end) > 32 || n == nil || n.Kind() != constant.Int || !constant.Compare(n, token.EQL, constant.MakeInt64(int64(len(prefix)))) {
		return nil
	}
	both, ok := ast.Unparen(ending.Cond).(*ast.BinaryExpr)
	if !ok || both.Op != token.LOR || hostIdent(info, hostNegated(both.X)) != hostIdent(info, a.Lhs[2]) ||
		!hostEmptyTest(info, both.Y, hostIdent(info, a.Lhs[1])) {
		return nil
	}
	guard, ok1 := loop.Body.List[0].(*ast.IfStmt)
	assign, ok2 := loop.Body.List[1].(*ast.AssignStmt)
	invoke, ok3 := loop.Body.List[2].(*ast.IfStmt)
	if !ok1 || !ok2 || !ok3 || guard.Init != nil || guard.Else != nil || !hostEmptyTest(info, guard.Cond, raw) ||
		len(assign.Rhs) != 1 || len(assign.Lhs) != 1 || invoke.Init == nil || len(at.Args) != 1 {
		return nil
	}
	trim, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	if !ok || !domainCallee(fn.pkg, trim, "strings", "TrimPrefix") || len(trim.Args) != 2 ||
		hostIdent(info, trim.Args[0]) != raw || hostIdent(info, assign.Lhs[0]) != hostIdent(info, at.Args[0]) {
		return nil
	}
	check, ok := invoke.Init.(*ast.AssignStmt)
	if !ok || len(check.Lhs) != 1 || len(check.Rhs) != 1 || ast.Unparen(check.Rhs[0]) != at {
		return nil
	}
	if _, ok := ast.Unparen(check.Lhs[0]).(*ast.Ident); !ok {
		return nil
	}
	return &hostFraming{Prefix: prefix, End: end, SourceParam: *rule.LineParameter}
}

const dnsWireClass = "ascii_ldh_label"

func dnsWireByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-'
}

// This is an inclusion test on a whole wire alphabet. It is intentionally
// one-sided: a separator inside that alphabet might still admit some labels.
func preservesDNSField(rule *hostLocalRule) bool {
	if rule == nil || rule.Framing == nil || rule.Framing.End == "" || rule.Separator == "" || rule.TrimPrefix == "" {
		return false
	}
	return !dnsWireByte(rule.Framing.End[0]) && !dnsWireByte(rule.Separator[0]) && !dnsWireByte(rule.TrimPrefix[0])
}

// Restrict a selectable string to the lower-case DNS wire alphabet and
// follow the fall-through edge of a pure rune filter for this whole class.
func passingWireRunes(s *program.Session, fn propertyFunction, st ast.Stmt, values map[types.Object]hostEntryValue, defs map[*types.Func]propertyFunction) (protocol.Evidence, bool) {
	test := fn
	loop, inline := st.(*ast.RangeStmt)
	var input, iterated types.Object
	if inline {
		input = hostIdent(fn.pkg.TypesInfo, loop.X)
		iterated = input
	} else {
		guard, ok := st.(*ast.IfStmt)
		if !ok || !hostRejects(guard) {
			return protocol.Evidence{}, false
		}
		call, ok := hostNegated(guard.Cond).(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return protocol.Evidence{}, false
		}
		input = hostIdent(fn.pkg.TypesInfo, call.Args[0])
		test = defs[typeutil.StaticCallee(fn.pkg.TypesInfo, call)]
		if test.decl == nil || test.fn.Signature().Recv() != nil || test.fn.Signature().Params().Len() != 1 || len(test.decl.Body.List) != 2 {
			return protocol.Evidence{}, false
		}
		loop, ok = test.decl.Body.List[0].(*ast.RangeStmt)
		end, returns := test.decl.Body.List[1].(*ast.ReturnStmt)
		if !ok || !returns || len(end.Results) != 1 || !hostBool(test.pkg.TypesInfo, end.Results[0], true) {
			return protocol.Evidence{}, false
		}
		iterated = test.fn.Signature().Params().At(0)
	}
	v := values[input]
	if input == nil || v.ArgIndex == 0 || input.Type().Underlying() != types.Typ[types.String] {
		return protocol.Evidence{}, false
	}
	max, known := hostRuneLimit(test, loop, iterated, !inline)
	if !known || max < 'z' {
		return protocol.Evidence{}, false
	}
	pt, ok := hostPoint(s, test, loop.Pos(), "The compiled rune filter passes every character in the symbolic DNS wire alphabet")
	if ok {
		for obj, alias := range values {
			if alias.ArgIndex == v.ArgIndex {
				alias.Class = dnsWireClass
				values[obj] = alias
			}
		}
	}
	return pt, ok
}

// Follow the first field for a known configuration value, or a symbolic
// lower bound for a line independently shown to be selectable at entry.
func boundConfigField(s *program.Session, fn propertyFunction, values map[types.Object]hostEntryValue) (*ast.AssignStmt, []protocol.Evidence) {
	stmts := fn.decl.Body.List
	if len(values) == 0 || len(stmts) < 4 {
		return nil, nil
	}
	loop, ok := stmts[3].(*ast.RangeStmt)
	if !ok || len(loop.Body.List) < 3 {
		return nil, nil
	}
	invoke, ok := loop.Body.List[2].(*ast.IfStmt)
	if !ok {
		return nil, nil
	}
	check, ok := invoke.Init.(*ast.AssignStmt)
	if !ok || len(check.Rhs) != 1 {
		return nil, nil
	}
	call, ok := ast.Unparen(check.Rhs[0]).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil, nil
	}
	field := hostIdent(fn.pkg.TypesInfo, call.Args[0])
	if field == nil {
		return nil, nil
	}
	rule := hostTokenField(s, fn, loop, call, field)
	if rule == nil || rule.Framing == nil {
		return nil, nil
	}
	frame := rule.Framing
	entry := values[fn.fn.Signature().Params().At(frame.SourceParam)]
	if entry.ArgIndex != 0 && entry.Class == "" && preservesDNSField(rule) &&
		!strings.ContainsRune(frame.Prefix+frame.End, 0) {
		values[field] = hostEntryValue{ArgIndex: entry.ArgIndex, Class: dnsWireClass}
		return check, rule.Evidence
	}
	line := entry.Text
	rest, hasPrefix := strings.CutPrefix(line, frame.Prefix)
	section, remainder, closed := strings.Cut(rest, frame.End)
	raw, _, _ := strings.Cut(section, rule.Separator)
	// Leading empty tokens may execute other statements in the loop. A prior
	// nonempty token could also exit on error before the next iteration.
	if !hasPrefix || !closed || remainder == "" || raw == "" {
		return nil, nil
	}
	value := strings.TrimPrefix(raw, rule.TrimPrefix)
	if value == "" {
		return nil, nil
	}
	values[field] = hostEntryValue{Text: value}
	return check, rule.Evidence
}

func hostRejects(guard *ast.IfStmt) bool {
	if guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 {
		return false
	}
	_, ok := guard.Body.List[0].(*ast.ReturnStmt)
	return ok
}

func hostEmptyTest(info *types.Info, expr ast.Expr, source types.Object) bool {
	test, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok || source == nil || test.Op != token.EQL || hostIdent(info, test.X) != source {
		return false
	}
	v := info.Types[test.Y].Value
	return v != nil && v.Kind() == constant.String && constant.StringVal(v) == ""
}

func hostSectionParameter(fn propertyFunction, split *ast.CallExpr) *int {
	if idx := hostParameter(fn, split.Args[0], split); idx != nil {
		return idx
	}
	info := fn.pkg.TypesInfo
	section := hostIdent(info, split.Args[0])
	if section == nil {
		return nil
	}
	for _, stmt := range fn.decl.Body.List {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || a.End() >= split.Pos() || a.Tok != token.DEFINE || len(a.Lhs) != 3 || len(a.Rhs) != 1 ||
			hostIdent(info, a.Lhs[0]) != section || !hostVariableUnchanged(fn, section, a.End(), split) {
			continue
		}
		cut, ok := ast.Unparen(a.Rhs[0]).(*ast.CallExpr)
		if !ok || len(cut.Args) != 2 || !domainCallee(fn.pkg, cut, "strings", "Cut") {
			continue
		}
		base := cut.Args[0]
		if sub, ok := ast.Unparen(base).(*ast.SliceExpr); ok {
			base = sub.X
		}
		return hostParameter(fn, base, cut)
	}
	return nil
}
