package handlers

import (
	"context"
	"go/ast"
	"go/types"
	"strings"
	"testing"
)

func TestLazySQLOpenRequiresKnownRegistration(t *testing.T) {
	s, _, _ := httpTestSession(t, `package main
import ("database/sql"; "database/sql/driver")
type legacy struct{}
func (*legacy) Open(string)(driver.Conn,error){panic("must not run")}
type eager struct{ legacy }
func (*eager) OpenConnector(string)(driver.Connector,error){panic("must not run")}
func init(){sql.Register("legacy", &legacy{})}
func init(){sql.Register("eager", &eager{})}
func main(){sql.Open("legacy","")}
`)
	roots, all, err := s.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p := roots[0]
	main := p.Types.Scope().Lookup("main").(*types.Func)
	decl := p.Syntax[0].Decls[len(p.Syntax[0].Decls)-1].(*ast.FuncDecl)
	site := decl.Body.List[0].(*ast.ExprStmt).X.(*ast.CallExpr)
	f := &httpFrame{function: &httpFunction{pkg: p, fn: main, name: main.FullName()}}
	db := all["database/sql"]
	open := &httpFunction{pkg: db, fn: db.Types.Scope().Lookup("Open").(*types.Func), name: "database/sql.Open"}
	for _, tc := range []struct {
		name, origin string
		succeeds     bool
	}{
		{"legacy", "", true}, {"eager", "", false}, {"absent", "", false}, {"legacy", "input", false},
	} {
		m := &httpPath{session: s}
		got := m.sqlOpen(f, site, open, []httpValue{{kind: "text", text: tc.name, origin: tc.origin}, {kind: "text"}})
		success := got.kind == "tuple" && len(got.items) == 2 && got.items[1].kind == "nil" && len(m.startupEvidence) == 2 && m.blocked == ""
		if success != tc.succeeds {
			t.Fatalf("driver %q from %q: %s, %s", tc.name, tc.origin, got.kind, m.blocked)
		}
	}
}

func TestConfiguredTLSHandlerIsConditionalEntry(t *testing.T) {
	s, req, _ := httpTestSession(t, `package main
import ("net/http"; "log")
func Sink(first, second []byte) {}
func paint(w http.ResponseWriter, r *http.Request) {Sink(nil,nil)}
func main(){
 mux:=http.NewServeMux(); mux.HandleFunc("/fixture",paint)
 srv:=&http.Server{Handler:mux}
 log.Println("starting")
 log.Fatal(srv.ListenAndServeTLS("cert.pem","key.pem"))
}`)
	m := analyzeHTTPPath(context.Background(), s, req.Condition.Binding)
	if m.hit == nil || m.hit.seed.Route.Pattern != "/fixture" || !strings.Contains(m.hit.seed.Route.Serving.Detail, "TLS") {
		t.Fatalf("wanted verified wiring and unresolved admission, got %s, %v", m.blocked, m.startupEvidence)
	}
}

func TestPendingTLSHandlerBodyEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, beforeCall, want string
	}{
		{"unchanged", "", "TRUE"},
		{"limited", "if len(body) > 8 { return }", "UNKNOWN"},
		{"reassigned", "body = []byte(\"fixture\")", "FALSE"},
		{"unreachable", "return", "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, `package main
import ("io"; "net/http"; "log")
func Sink(first,second []byte){}
func paint(w http.ResponseWriter,r *http.Request) {
 body,err:=io.ReadAll(r.Body); if err!=nil{return}
 `+tc.beforeCall+`; Sink(body,nil)
}

func main(){mux:=http.NewServeMux();mux.HandleFunc("/fixture",paint);srv:=&http.Server{Handler:mux};log.Println("start");log.Fatal(srv.ListenAndServeTLS("cert.pem","key.pem"))}`)
			answer := (HTTPArgumentControl{}).Check(t.Context(), s, req)
			if answer.Status != tc.want {
				t.Fatalf("want %s, got %s: %s", tc.want, answer.Status, answer.Basis.Reason)
			}
			if tc.want == "TRUE" {
				seed := HTTPJointSeed(t.Context(), s, req.Condition.Binding)
				if seed == nil || seed.PathID != answer.Basis.HTTPPath.PathID || seed.Route.Pattern != "/fixture" {
					t.Fatal("body and reachability must replay the registered invocation")
				}
			}
		})
	}
}

func TestRegisteredHandlerReportsLocalStop(t *testing.T) {
	s, req, _ := httpTestSession(t, `package main
import ("net/http"; "os")
func Sink(first, second []byte) {}
func paint(w http.ResponseWriter, r *http.Request){ data,_:=os.ReadFile("fixture"); Sink(data,nil) }
func main(){ mux:=http.NewServeMux(); mux.HandleFunc("/fixture", paint); http.ListenAndServeTLS(":443","","",mux) }`)
	got := (HTTPArgumentControl{}).Check(t.Context(), s, req)
	if got.Status != "UNKNOWN" || !strings.Contains(got.Basis.Reason, "registered handlers") {
		t.Fatalf("want unresolved registered path, got %s: %s", got.Status, got.Basis.Reason)
	}
	for _, ev := range got.Basis.Evidence {
		if strings.Contains(ev.Function, "paint") && strings.Contains(ev.Detail, "read") && ev.Line > 0 {
			return
		}
	}
	t.Fatal("missing handler-local file-read evidence")
}
