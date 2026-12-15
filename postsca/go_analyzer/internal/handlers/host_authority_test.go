package handlers

import (
	"go/ast"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/types/typeutil"
)

func TestHostAuthorityProvenance(t *testing.T) {
	const wrapper = `func sample(guard bool, authority string) {
	if guard { return }
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host = authority
		port = ""
	}
	if port == "" { port = "80" }
	if ok := Sink(host); ok { return }
}
`
	cases := []struct {
		name, from, to string
		want           bool
	}{
		{name: "fallback", want: true},
		{name: "portBeforeHost", from: "host = authority\n\t\tport = \"\"", to: "port = \"\"\n\t\thost = authority", want: true},
		{name: "alternateValue", from: "host = authority", to: `host = "example.test"`},
		{name: "wrongOutcome", from: "if err != nil", to: "if err == nil"},
		{name: "otherResult", from: "Sink(host)", to: "Sink(port)"},
		{name: "localSplitter", from: "net.SplitHostPort(authority)", to: "SplitHostPort(authority)"},
		{name: "changedSource", from: "if err != nil", to: `authority = "example.test"; if err != nil`},
		{name: "changedHost", from: "if ok :=", to: `host = "example.test"; if ok :=`},
		{name: "aliasedHost", from: "if ok :=", to: `p := &host; *p = "example.test"; if ok :=`},
	}
	var source strings.Builder
	source.WriteString(`package main
import ("net"; "os")
func Sink(string) bool { return true }
func SplitHostPort(string) (string, string, error) { return "", "", nil }
func main() { fallback(len(os.Args) > 2, os.Getenv("TEST_AUTHORITY")) }
`)
	for _, tc := range cases {
		body := strings.Replace(wrapper, "func sample", "func "+tc.name, 1)
		if tc.from != "" {
			body = strings.Replace(body, tc.from, tc.to, 1)
		}
		if tc.name == "otherResult" {
			body = strings.Replace(body, "if ok :=", "_ = host; if ok :=", 1)
		}
		source.WriteString(body)
	}
	session, _, _ := httpTestSession(t, source.String())
	roots, all, err := session.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pkg := roots[0]
	sink := pkg.Types.Scope().Lookup("Sink").(*types.Func)
	entries := entryHostInputs(session, all, map[*types.Func][3]string{sink: {netModule, netModule + "/idna", "ToASCII"}})
	receipts := map[string]*hostInput{}
	for fn, owner := range propertyFunctions(all) {
		if owner.pkg != pkg {
			continue
		}
		for node := range ast.Preorder(owner.decl.Body) {
			call, ok := node.(*ast.CallExpr)
			if ok && typeutil.StaticCallee(pkg.TypesInfo, call) == sink {
				receipts[fn.Name()] = describeHostInput(session, pkg, owner.decl, call, entries)
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := receipts[tc.name]
			if input == nil {
				t.Fatal("fixture produced no typed call")
			}
			if (input.Authority != nil) != tc.want {
				t.Fatalf("unexpected authority source: %+v", input.Authority)
			}
			if !tc.want {
				return
			}
			if input.Origin != "expression" || input.Authority.Parameter != 1 || input.DirectEntry || input.Entry != nil {
				t.Fatalf("wrong parameter or unsupported entry claim: %+v", input)
			}
			ev := input.Authority.Evidence
			if len(ev) != 2 || ev[0].Line >= ev[1].Line || ev[0].File != ev[1].File ||
				ev[0].Function != ev[1].Function || ev[0].SHA256 == "" || ev[1].SHA256 != ev[0].SHA256 {
				t.Fatalf("expected source locations for the split and fallback: %+v", ev)
			}
		})
	}
}
