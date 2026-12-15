package handlers

import (
	"go/ast"
	"go/types"
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

func TestRequestHostCallerUsesTypedArgumentAndLinkedOwner(t *testing.T) {
	const source = `package main
import "net/http"
func collect(scheme, authority string) {}
func other(scheme, authority string) {}
type reader struct{}
func (s *reader) URL(r *http.Request) { collect(r.URL.Scheme, r.URL.Host) }
func headers(r *http.Request) { collect("", r.Host) }
func wrongSlot(r *http.Request) { collect(r.URL.Host, "fixed") }
func unrelated(r *http.Request) { other("", r.URL.Host) }
func nested(r *http.Request) { f := func(){ collect("",r.URL.Host) }; f() }
type mimic struct{Host string}
func fake(r *mimic) { collect("",r.Host) }
type wrapper struct{*http.Request}
func embedded(r *wrapper) { collect("",r.Host) }
func replaced(r, other *http.Request) { r=other; collect("",r.URL.Host) }
func notLinked(r *http.Request) { collect("",r.URL.Host) }
func main() {}
`
	session, _, _ := httpTestSession(t, source)
	roots, _, err := session.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pkg := roots[0]
	scope := pkg.Types.Scope()
	helper := scope.Lookup("collect").(*types.Func)
	active := &executableInventory{names: map[string]bool{}}
	control := &executableInventory{names: map[string]bool{}}
	for _, name := range []string{"headers", "wrongSlot", "unrelated", "nested", "fake", "embedded", "replaced", "notLinked"} {
		sym := scope.Lookup(name).(*types.Func).FullName()
		control.names[sym] = true
		active.names[sym] = name != "notLinked"
	}
	method := pkg.PkgPath + ".(*reader).URL"
	active.names[method], control.names[method] = true, true
	for _, reverse := range []bool{false, true} {
		imageA, imageB := active, control
		if reverse {
			imageA, imageB = imageB, imageA
		}
		receipt := &hostAuthority{Parameter: 1}
		addRequestHostCallers(session, pkg, map[*types.Func][]*hostAuthority{helper: {receipt}}, imageA, imageB)
		if len(receipt.RequestHostCallers) != 2 {
			t.Fatalf("wrong host field receipts: %+v", receipt)
		}
		got := map[string]protocol.Evidence{}
		for _, caller := range receipt.RequestHostCallers {
			if !authorityPointsOrdered(caller.CallSite, caller.FieldSite) || caller.CallSite.SHA256 == "" || !caller.ParameterHostPreserved {
				t.Fatalf("unbound source evidence: %+v", caller)
			}
			got[caller.Field] = caller.CallSite
		}
		if got["http.Request.URL.Host"].Line != 6 || got["http.Request.Host"].Line != 7 {
			t.Fatalf("path or caller identity mismatch: %+v", got)
		}
	}
}

func TestRequestHostPreservedToFieldRead(t *testing.T) {
	const source = `package main
import ("net/http"; "net/url"; "errors")
func collect(scheme, authority string) {}
func opaque(*url.URL) string { return "https" }
func consume(*http.Request) {}
func guarded(r *http.Request, allow bool) error {
  scheme := r.URL.Scheme
  switch scheme { case "https": case "http": if !allow { return errors.New("stop") }; default: return errors.New("scheme") }
  collect(scheme, r.URL.Host); return nil
}
func write(r *http.Request) { r.URL.Host="example.test"; collect("",r.URL.Host) }
func replaceURL(r *http.Request,u *url.URL) { r.URL=u; collect("",r.URL.Host) }
func throughAlias(r *http.Request) { u:=r.URL; u.Host="example.test"; collect("",r.URL.Host) }
func passRequest(r *http.Request) { consume(r); collect("",r.URL.Host) }
func passURL(r *http.Request) { opaque(r.URL); collect("",r.URL.Host) }
func capture(r *http.Request) { defer func(){ _=r.URL.Host }(); collect("",r.URL.Host) }
func argument(r *http.Request) { collect(opaque(r.URL),r.URL.Host) }
func wait(r *http.Request,c chan bool) { <-c; collect("",r.URL.Host) }
func second(r,other *http.Request) { collect("",other.URL.Host) }
func main(){}
`
	session, _, _ := httpTestSession(t, source)
	roots, all, err := session.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pkg := roots[0]
	helper := pkg.Types.Scope().Lookup("collect").(*types.Func)
	checked := 0
	for fn, owner := range propertyFunctions(all) {
		if owner.pkg != pkg {
			continue
		}
		for node := range ast.Preorder(owner.decl.Body) {
			call, ok := node.(*ast.CallExpr)
			if !ok || typeutil.StaticCallee(pkg.TypesInfo, call) != helper {
				continue
			}
			checked++
			got := requestParameterHostPreserved(owner, call)
			if got != (fn.Name() == "guarded") {
				t.Errorf("%s: unexpected entry-field preservation %t", fn.Name(), got)
			}
		}
	}
	if checked != 10 {
		t.Fatalf("checked %d call sites", checked)
	}
}
