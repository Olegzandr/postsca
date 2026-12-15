package handlers

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"example.org/postsca-go-analyzer/internal/protocol"
)

type httpLengthDomain struct {
	minimum  int64
	maximum  *int64
	evidence []protocol.Evidence
	reasons  []string
}

// constrainLengthGuard handles only a side-effect-free early rejection. It
// proves a nonempty continuation domain, not that arbitrary input passes.
func (m *httpPath) constrainLengthGuard(f *httpFrame, branch *ast.IfStmt) bool {
	if branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 1 {
		return false
	}
	ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 0 {
		return false
	}
	guard, ok := ast.Unparen(branch.Cond).(*ast.BinaryExpr)
	if !ok {
		return false
	}
	length, bound, op := guard.X, guard.Y, guard.Op
	if _, ok := ast.Unparen(length).(*ast.CallExpr); !ok {
		length, bound = bound, length
		switch op {
		case token.LSS:
			op = token.GTR
		case token.LEQ:
			op = token.GEQ
		case token.GTR:
			op = token.LSS
		case token.GEQ:
			op = token.LEQ
		}
	}
	call, ok := ast.Unparen(length).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	// This is a recognizer before the normal evaluator. Never invoke a wrapper
	// (or another effectful operand) speculatively and evaluate it again on
	// fallback. Transformations are supported when already assigned to a name.
	if _, pure := ast.Unparen(call.Args[0]).(*ast.Ident); !pure {
		return false
	}
	name, ok := ast.Unparen(call.Fun).(*ast.Ident)
	info := f.function.pkg.TypesInfo
	if !ok || info.ObjectOf(name) != types.Universe.Lookup("len") {
		return false
	}
	c := info.Types[bound].Value
	if c == nil || c.Kind() != constant.Int {
		return false
	}
	n, exact := constant.Int64Val(c)
	if !exact || n < 0 || n > 1<<30 {
		return false
	}
	if op != token.GTR && op != token.GEQ && op != token.LSS && op != token.LEQ && op != token.NEQ {
		return false
	}
	v := m.expression(f, call.Args[0])
	if (v.kind != "text" && v.kind != "bytes") || v.origin == "" || m.domains[v.origin] == nil {
		return false
	}
	d := m.domains[v.origin]
	n -= int64(len(v.suffix))
	lower := d.minimum
	var upper *int64
	if d.maximum != nil {
		value := *d.maximum
		upper = &value
	}
	setMax := func(value int64) {
		if upper == nil || value < *upper {
			upper = &value
		}
	}
	setMin := func(value int64) {
		if value > lower {
			lower = value
		}
	}
	switch op {
	case token.GTR: // reject len > n; continue at len <= n
		setMax(n)
	case token.GEQ:
		setMax(n - 1)
	case token.LSS:
		setMin(n)
	case token.LEQ:
		setMin(n + 1)
	case token.NEQ:
		setMin(n)
		setMax(n)
	}
	if upper != nil && *upper < lower {
		m.stop(f.function, branch.Cond.Pos(), "The same-path byte-length guards have an empty continuation domain; no candidate invocation is established")
		return true
	}
	d.minimum, d.maximum = lower, upper
	maximum := "unbounded"
	if upper != nil {
		maximum = fmt.Sprint(*upper)
	}
	reason := fmt.Sprintf("The pure early-return guard leaves source %s with byte length in [%d,%s]; len observes this source plus a %d-byte suffix", v.origin, lower, maximum, len(v.suffix))
	point := m.location(f.function, branch.Cond.Pos(), reason)
	d.evidence = append(d.evidence, point)
	d.reasons = append(d.reasons, reason)
	m.chain = append(m.chain, point)
	return true
}
