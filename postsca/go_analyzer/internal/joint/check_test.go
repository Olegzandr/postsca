package joint

import (
	"context"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func fixture(t *testing.T, extra, body, firstBody string) (*program.Session, []protocol.Evidence, string) {
	t.Helper()
	dir := t.TempDir()
	source := "package main\ntype Device struct { enabled bool }\nfunc (*Device) First(){" + firstBody + "}\nfunc (*Device) Second(){}\n" + extra + "\nfunc main(){" + body + "}\n"
	for name, data := range map[string]string{"go.mod": "module example.com/joint\n\ngo 1.26.0\n", "main.go": source} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	session := program.NewSession(protocol.ProjectRef{Directory: dir, Package: ".", Tags: []string{}})
	pkgs, _, err := session.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pkg := pkgs[0]
	var sites [2]protocol.Evidence
	ast.Inspect(pkg.Syntax[0], func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		i, ok := map[string]int{"First": 0, "Second": 1}[sel.Sel.Name]
		if !ok {
			return true
		}
		sites[i], err = session.Evidence(pkg.Fset, call.Lparen, sel.Sel.Name)
		if err != nil {
			t.Fatal(err)
		}
		return true
	})
	for _, s := range sites {
		if s.File == "" {
			t.Fatal("missing selected call")
		}
	}
	return session, sites[:], source
}

func TestJointLocalObjectPaths(t *testing.T) {
	tests := []struct {
		name, extra, body, methodBody, status, code string
		evidence                                    []string
	}{
		{"alias", "", "p:=new(Device); q:=p; p.First(); q.Second()", "", "TRUE", "joint_path_confirmed", []string{"allocates local object", "Local q refers", "Reached selected case 2"}},
		{"separate", "", "p:=new(Device); q:=new(Device); p.First(); q.Second()", "", "FALSE", "joint_different_objects", []string{"Reached selected case 1", "Reached selected case 2"}},
		{"branches", "", "p:= &Device{}; if p.enabled {p.First()} else {p.Second()}", "", "FALSE", "joint_exclusive_branches", []string{"Guard evaluates to false"}},
		{"exclusive even when guard unknown", "var flag bool; func choose()bool{return flag}", "p:=new(Device); if choose(){p.First()} else {p.Second()}", "", "FALSE", "joint_exclusive_branches", []string{"side-effect-free guard"}},
		{"opaque guard", "func choose()bool{panic(42)}", "p:=new(Device); if choose(){p.First()} else {p.Second()}", "", "UNKNOWN", "joint_value_unknown", nil},
		{"updated field", "", "p:= &Device{enabled:true}; q:=p; p.First(); q.enabled=false; if p.enabled {p.Second()}", "", "FALSE", "joint_guard_false", []string{"enabled = true", "Write object", "enabled = false", "Guard evaluates to false"}},
		{"factory", "func choose(p *Device)*Device{return p}", "p:=new(Device); p.First(); q:=choose(p); q.Second()", "", "UNKNOWN", "joint_receiver_unknown", []string{"Reached selected case 1", "returned by this call"}},
		{"copy distinct", "", "var a Device; b:=a; a.First(); b.Second()", "", "FALSE", "joint_different_objects", nil},
		{"address of local", "", "var a Device; p:= &a; a.First(); p.Second()", "", "TRUE", "joint_path_confirmed", nil},
		{"pointer reassigned", "", "p:=new(Device); q:=p; p.First(); q=new(Device); q.Second()", "", "FALSE", "joint_different_objects", nil},
		{"shadowing", "", "p:=new(Device); p.First(); {p:=new(Device); p.Second()}", "", "FALSE", "joint_different_objects", nil},
		{"unknown method effect", "", "p:=new(Device); p.First(); p.Second()", "panic(42)", "UNKNOWN", "joint_call_unknown", nil},
		{"unknown external effect", "func alter(p *Device){p.enabled=true}", "p:=new(Device); p.First(); alter(p); p.Second()", "", "UNKNOWN", "joint_call_unknown", nil},
		{"init panic", "func init(){panic(42)}", "p:=new(Device); p.First(); p.Second()", "", "UNKNOWN", "joint_initialization_unknown", nil},
		{"loop", "", "p:=new(Device); for p.enabled {p.First()}; p.Second()", "", "UNKNOWN", "joint_statement_unknown", nil},
		{"guard reentry", "", "p:=new(Device); again: if p.enabled {p.First()} else {p.Second()}; p.enabled = !p.enabled; goto again", "", "UNKNOWN", "joint_statement_unknown", nil},
		{"return", "", "p:=new(Device); p.First(); return; p.Second()", "", "FALSE", "joint_return_before_pair", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			session, sites, source := fixture(t, tc.extra, tc.body, tc.methodBody)
			status, basis := Check(context.Background(), session, sites, true)
			if status != tc.status || basis.Code != tc.code {
				t.Fatalf("expected %s/%s; got %s %+v", tc.status, tc.code, status, basis)
			}
			if session.LoadCount() != 1 {
				t.Fatalf("loaded %d times", session.LoadCount())
			}
			var trace []string
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(source)))
			for _, ev := range basis.Evidence {
				if ev.SHA256 != digest || ev.Line <= 0 || ev.Column <= 0 {
					t.Fatal(ev)
				}
				trace = append(trace, ev.Detail)
			}
			for _, fragment := range tc.evidence {
				if !strings.Contains(strings.Join(trace, "\n"), fragment) {
					t.Errorf("missing %q in %v", fragment, trace)
				}
			}
		})
	}
}

func TestJointUsesFrozenBytesIncludingSiteHash(t *testing.T) {
	session, sites, _ := fixture(t, "", "p:=new(Device); p.First(); p.Second()", "")
	if err := os.WriteFile(sites[0].File, []byte("replaced after loading"), 0600); err != nil {
		t.Fatal(err)
	}
	if status, basis := Check(context.Background(), session, sites, true); status != "TRUE" {
		t.Fatal(status, basis)
	}
	siteTwice := []protocol.Evidence{sites[0], sites[0]}
	if status, basis := Check(context.Background(), session, siteTwice, false); status != "TRUE" {
		t.Fatal(status, basis)
	}
	sites[0].SHA256 = strings.Repeat("0", 64)
	if status, basis := Check(context.Background(), session, sites, true); status != "UNKNOWN" || basis.Code != "joint_scope_unknown" {
		t.Fatal(status, basis)
	}
}
