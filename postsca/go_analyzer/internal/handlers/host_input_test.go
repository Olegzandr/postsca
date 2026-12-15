package handlers

import (
	"go/ast"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/types/typeutil"
)

func TestFramedHostSuffix(t *testing.T) {
	const producer = `func split(s string)(head, tail string, err error) {
	    if strings.EqualFold(s,"local") { return s,"",nil }
	    i:=strings.LastIndexByte(s,'|'); if i == -1 { return "","",errors.New("separator") }
	    head=s[:i]; tail=s[i+1:]
	    if head=="" { return "","",errors.New("head") }; if tail=="" { return "","",errors.New("tail") }
	    return
	}
	`
	const consumer = `func pass(s string) {
	    if s == "" { return }
	    _, field, err := split(s); if err != nil { return }; Sink(field)
	}
	`
	source := `package main
	import("os"; "strings"; "errors")
	func Sink(s string){}
	` + producer + consumer
	type variant struct{ fn, callee, original, replacement string }
	variants := []variant{
		{"allowlist", "splitFiltered", "if tail==", `if tail!="example.test" { return "","",errors.New("filtered") }; if tail==`},
		{"alwaysFails", "splitFail", "return\n", `return head,tail,errors.New("stop")` + "\n"},
		{"exceptionInShape", "splitSpecial", `"local"`, `"local|test"`},
	}
	for _, v := range variants {
		source += strings.Replace(strings.Replace(producer, "func split(", "func "+v.callee+"(", 1), v.original, v.replacement, 1)
		source += strings.Replace(strings.Replace(consumer, "func pass(", "func "+v.fn+"(", 1), ":= split(s)", ":= "+v.callee+"(s)", 1)
	}
	source += `func extra(s string) { _,v,e := split(s); if e!=nil || v=="local" {return}; Sink(v) }
	func changed(s string){ _,v,e := split(s); if e!=nil {return}; v=strings.ToLower(v); Sink(v) }
	func otherSlot(s string){ v,_,e := split(s); if e!=nil {return}; Sink(v) }
	func otherError(s string, earlier error){ _,v,_ := split(s); if earlier!=nil {return}; Sink(v) }
	func main(){ pass(os.Args[1]) }
	`
	session, _, _ := httpTestSession(t, source)
	roots, all, err := session.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pkg := roots[0]
	sink := pkg.Types.Scope().Lookup("Sink").(*types.Func)
	targets := map[*types.Func][3]string{sink: {netModule, netModule + "/idna", "ToUnicode"}}
	entries := entryHostInputs(session, all, targets)
	checks := map[string]bool{}
	for fn, owner := range propertyFunctions(all) {
		if owner.pkg != pkg {
			continue
		}
		for node := range ast.Preorder(owner.decl.Body) {
			call, ok := node.(*ast.CallExpr)
			if !ok || typeutil.StaticCallee(pkg.TypesInfo, call) != sink {
				continue
			}
			input := describeHostInput(session, pkg, owner.decl, call, entries)
			checks[fn.Name()] = input != nil && input.Projection != nil && input.Projection.Success != nil
			if fn.Name() == "pass" && checks["pass"] {
				path := input.Projection.Success
				if input.Entry == nil || input.Entry.ArgIndex != 1 || input.Entry.Class != "ascii_ldh_label" ||
					path.ErrorIndex != 2 || path.Consumer.Line != pkg.Fset.Position(call.Lparen).Line ||
					path.Consumer.Column != pkg.Fset.Position(call.Lparen).Column || path.Return.SHA256 == "" ||
					path.Return.Function != input.Producer {
					t.Fatalf("entry, return or consumer missing: %+v", input)
				}
			}
		}
	}
	if len(checks) != 8 || len(entries) != 1 || !checks["pass"] {
		t.Fatalf("checked %v, entry count %d", checks, len(entries))
	}
	for name, accepted := range checks {
		if accepted != (name == "pass") {
			t.Errorf("%s unexpectedly accepted: %v", name, accepted)
		}
	}
}

func TestTypedHostnameInput(t *testing.T) {
	const source = `package main
import "strings"
func Sink(text string) {}
func direct(text string) { Sink(text) }
func guarded(text string) { if text == "only" { Sink(text) } }
func changed(text string) { text = strings.ToLower(text); Sink(text) }
func split(text string)(head, tail string) {
    pos := strings.LastIndexByte(text, '@')
    if pos < 0 { return "", "" }
    tail = text[pos+1:]; return
}

func other(text string)(head, tail string) {
    pos := strings.LastIndexByte(text, '@')
    tail = text[pos+1:]
    if pos == 0 { return "", "other" }; return
}
func part(text string) { _, v := split(text); Sink(v) }
func otherPart(text string) { _, v := other(text); Sink(v) }
func main() { direct("example.test"); guarded("only"); part("user@example.test") }
`
	session, _, _ := httpTestSession(t, source)
	roots, all, err := session.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pkg := roots[0]
	sink := pkg.Types.Scope().Lookup("Sink").(*types.Func)
	entries := entryHostInputs(session, all, map[*types.Func][3]string{sink: {netModule, netModule + "/idna", "ToASCII"}})
	receipts := map[string]*hostInput{}
	for fn, owner := range propertyFunctions(all) {
		ast.Inspect(owner.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if ok && typeutil.StaticCallee(pkg.TypesInfo, call) == sink {
				receipts[fn.Name()] = describeHostInput(session, pkg, owner.decl, call, entries)
			}
			return true
		})
	}
	direct := receipts["direct"]
	if len(entries) != 1 || direct == nil || !direct.DirectEntry || direct.Parameter == nil ||
		*direct.Parameter != 0 || direct.Entry == nil || direct.Entry.Text != "example.test" || len(direct.Entry.Evidence) != 2 {
		t.Fatalf("direct string did not reach the same call: %+v", direct)
	}
	if guarded := receipts["guarded"]; guarded == nil || guarded.Origin != "parameter" || guarded.DirectEntry || guarded.Entry != nil {
		t.Fatalf("input admitted through an unproved guard: %+v", guarded)
	}
	if changed := receipts["changed"]; changed == nil || changed.Origin == "parameter" || changed.Entry != nil {
		t.Fatal("reassigned parameter treated as original input")
	}
	part := receipts["part"]
	if part == nil || part.ResultIndex == nil || *part.ResultIndex != 1 || part.Projection == nil ||
		part.Projection.Delimiter != '@' || part.Entry != nil {
		t.Fatalf("missing conditional suffix provenance: %+v", part)
	}
	if p := receipts["otherPart"]; p == nil || p.Projection != nil {
		t.Fatal("a different return value was ignored")
	}
}

func TestHostnameFromProcessArgument(t *testing.T) {
	const prefix = `package main
import "os"
func Sink(text string) {}
func pass(text string) { Sink(text) }
`
	for _, tc := range []struct {
		name, body string
		open       bool
	}{
		{"unrestricted", "func main(){ pass(os.Args[1]) }", true},
		{"filtered", "func main(){ v:=os.Args[1]; if v==\"example.test\" { pass(v) } }", false},
		{"reassigned", "func init(){ os.Args=[]string{\"cmd\",\"example\"} }; func main(){ pass(os.Args[1]) }", false},
		{"element-overwritten", "func init(){ os.Args[1]=\"example\" }; func main(){ pass(os.Args[1]) }", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, _, _ := httpTestSession(t, prefix+tc.body)
			roots, all, err := session.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			sink := roots[0].Types.Scope().Lookup("Sink").(*types.Func)
			entries := entryHostInputs(session, all, map[*types.Func][3]string{sink: {netModule, netModule + "/idna", "ToUnicode"}})
			if (len(entries) == 1) != tc.open {
				t.Fatalf("unexpected input domain: %+v", entries)
			}
			for _, entry := range entries {
				if entry.ArgIndex != 1 || entry.Text != "" || len(entry.Evidence) != 2 {
					t.Fatal("missing source binding for the variable input")
				}
			}
		})
	}
}

func TestHostnameBuildGuard(t *testing.T) {
	const prefix = `package main
import "runtime"
const selected = runtime.GOOS != ""
var enabled = true
func Sink(text string) {}
func stop() { panic("stop") }
`
	for _, tc := range []struct{ name, body, want string }{
		{"early-return-skipped", `if !selected { return }; Sink("example.test")`, "example.test"},
		{"else-with-initializer", `if host := "example.test"; !selected { Sink("other.test") } else { Sink(host) }`, "example.test"},
		{"selected-return", `if selected { return }; Sink("other.test")`, ""},
		{"unknown-guard", `if enabled { Sink("example.test") }`, ""},
		{"initializer-can-stop", `if stop(); selected { Sink("example.test") }`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, _, _ := httpTestSession(t, prefix+"func main(){"+tc.body+"}")
			roots, all, err := session.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			sink := roots[0].Types.Scope().Lookup("Sink").(*types.Func)
			entries := entryHostInputs(session, all, map[*types.Func][3]string{sink: {netModule, netModule + "/idna", "ToASCII"}})
			if tc.want == "" && len(entries) != 0 || tc.want != "" && len(entries) != 1 {
				t.Fatalf("unexpected number of proven inputs: %d", len(entries))
			}
			for _, entry := range entries {
				if entry.Text != tc.want || len(entry.Evidence) < 2 {
					t.Fatalf("unexpected input or missing branch evidence: %+v", entry)
				}
			}
		})
	}
}
