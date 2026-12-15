package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTTPImportedInitReceiver(t *testing.T) {
	const root = `package main
import ("net/http"; "example.org/startup")
func serve(w http.ResponseWriter, r *http.Request){ startup.Dispatch() }
func main(){ http.HandleFunc("/",serve); http.ListenAndServe(":8080",nil) }
`
	const api = `package startup
type Service struct{ Enabled bool; Hook func() }
type View Service
var Default *Service
func Sink(){}
func (*View) Send(){Sink()}
func (s *Service) view()*View{return (*View)(s)}
func Dispatch(){Default.view().Send()}
`
	const factory = `func makeService()*Service{s:=&Service{}; s.Enabled=true; s.Hook=func(){}; return s}`
	for _, tc := range []struct{ name, init, make, main, want string }{
		{"constructor", "Default=makeService()", factory, "", "TRUE"},
		{"direct-allocation", "Default=new(Service)", "", "", "TRUE"},
		{"conditional-init", "if false {Default=new(Service)}", "", "", "UNKNOWN"},
		{"nil-return", "Default=makeService()", "func makeService()*Service{return nil}", "", "UNKNOWN"},
		{"later-rebind", "Default=makeService();Default=nil", factory, "", "UNKNOWN"},
		{"external-rebind", "Default=makeService()", factory, "func reset(){startup.Default=nil}", "UNKNOWN"},
		{"slot-escape", "Default=makeService()", factory, "func slot()**startup.Service{return &startup.Default}", "UNKNOWN"},
		{"constructor-rebind", "Default=makeService()", "func makeService()*Service{s:=new(Service);s=nil;return s}", "", "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, req, file := httpTestSession(t, root+tc.main)
			dir := filepath.Dir(file)
			if err := os.Mkdir(filepath.Join(dir, "lib"), 0755); err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string]string{
				"go.mod":     "module example.org/http-path-test\n\ngo 1.26\nrequire example.org/startup v0.0.0\nreplace example.org/startup => ./lib\n",
				"lib/go.mod": "module example.org/startup\n\ngo 1.26\n",
				"lib/api.go": api + tc.make + "\nfunc init(){" + tc.init + "}\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			req.Condition.Kind, req.Condition.State, req.Condition.Control = "operation", "reachable", nil
			req.Condition.Binding.Module, req.Condition.Binding.Package = "example.org/startup", "example.org/startup"
			got := (OperationReachable{}).Check(context.Background(), session, req)
			if got.Status != tc.want {
				t.Fatalf("want %s, got %+v", tc.want, got)
			}
			if tc.want == "TRUE" {
				for _, e := range got.Basis.Evidence {
					if e.Function == "example.org/startup.init" && strings.Contains(e.Detail, "Unconditional initialization") {
						return
					}
				}
				t.Fatal("missing source location for init store")
			}
		})
	}
}
