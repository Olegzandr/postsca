package handlers

import (
	"context"
	"go/ast"
	"os"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

func TestReferencedCallbackSites(t *testing.T) {
	dir := t.TempDir()
	src := `package main
import ("crypto/tls"; "net/http")
func marker() {}
type hook func(string, *tls.Conn) http.RoundTripper
type other struct { TLSNextProto map[string]hook }
func invoked() { f := func(){ marker() }; f(); f() }
func immediate() { (func(){ marker() })() }
func dormant() { f := func(){ marker() }; _ = f }
func replaced() { f := func(){ marker() }; f = func(){}; f() }
func escaped() { f := func(){ marker() }; ptr := &f; *ptr = func(){}; f() }
func registered(t *http.Transport) {
 step := func(){ marker() }
 t.TLSNextProto["fixture"] = func(string, *tls.Conn) http.RoundTripper { step(); return nil }
}
func unrelated(t *other) { t.TLSNextProto["fixture"] = func(string, *tls.Conn) http.RoundTripper { marker(); return nil } }
func main(){}
`
	for file, data := range map[string]string{"go.mod": "module example.org/callbacks\n\ngo 1.26\n", "main.go": src} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	session := program.NewSession(protocol.ProjectRef{Directory: dir, Package: "."})
	roots, _, err := session.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p := roots[0]
	want := map[string]int{"invoked": 1, "immediate": 1, "dormant": 0, "replaced": 0, "escaped": 0, "registered": 1, "unrelated": 0}
	for _, file := range p.Syntax {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			n, ok := want[fn.Name.Name]
			if !ok {
				continue
			}
			got := 0
			referencedCalls(p.TypesInfo, fn.Body, func(call *ast.CallExpr) {
				if callee := typeutil.StaticCallee(p.TypesInfo, call); callee != nil && callee == p.Types.Scope().Lookup("marker") {
					got++
				}
			})
			if n != got {
				t.Errorf("%s: got %d marker sites, want %d", fn.Name.Name, got, n)
			}
			delete(want, fn.Name.Name)
		}
	}
	if len(want) != 0 {
		t.Fatalf("unvisited functions: %v", want)
	}
}

func TestOperationThroughDependency(t *testing.T) {
	for _, tc := range []struct {
		name, main, present, reachable string
	}{
		{"direct-chain", "bridge.Visit()", "TRUE", "TRUE"},
		{"dormant-entry", "if false { bridge.Visit() }", "TRUE", "FALSE"},
		{"other-API", "bridge.Other()", "FALSE", "FALSE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"go.mod":             "module example.org/app\n\ngo 1.26\nrequire example.org/wrapper v1.0.0\nreplace example.org/wrapper => ./wrapper\n",
				"main.go":            "package main\nimport bridge \"example.org/wrapper\"\nfunc main() { " + tc.main + " }\n",
				"wrapper/go.mod":     "module example.org/wrapper\n\ngo 1.26\n",
				"wrapper/bridge.go":  "package wrapper\nimport \"example.org/wrapper/api\"\nfunc Visit() { step() }; func Other() {}; func step() { var counter api.Counter; counter.Tick() }\n",
				"wrapper/api/api.go": "package api\ntype Counter struct{}\nfunc (*Counter) Tick() {}\n",
			}
			for name, source := range files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ref := protocol.ProjectRef{Directory: root, Package: "."}
			session := program.NewSession(ref)
			session.CallCoverage = true
			req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{
				Kind: "operation", Binding: protocol.Binding{ID: "op", ComponentID: "wrapper", Module: "example.org/wrapper",
					Package: "example.org/wrapper/api", Symbol: "(*Counter).Tick"}}}
			req.Condition.State = "present"
			result := (OperationPresent{}).Check(context.Background(), session, req)
			if result.Status != tc.present {
				t.Fatalf("present: %s %s", result.Status, result.Basis.Reason)
			}
			if tc.present == "TRUE" && (result.Basis.Code != "typed_call_present" || len(result.Basis.Evidence) != 1 ||
				filepath.Base(result.Basis.Evidence[0].File) != "bridge.go" || result.Basis.Evidence[0].SHA256 == "") {
				t.Fatalf("missing dependency call site: %+v", result.Basis)
			}
			if tc.present == "FALSE" && result.Basis.CallCoverage != nil {
				t.Fatal("an uncalled dependency function contains the operation; build-wide absence cannot be certified")
			}
			req.Condition.State = "reachable"
			result = (OperationReachable{}).Check(context.Background(), session, req)
			if result.Status != tc.reachable {
				t.Fatalf("reachable: %s %s", result.Status, result.Basis.Reason)
			}
		})
	}
}
