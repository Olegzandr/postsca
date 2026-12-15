package handlers

import (
	"context"
	"strings"
	"testing"
)

func TestFileReadStartupPaths(t *testing.T) {
	const prefix = `package main
import ("io/ioutil"; "os"; "net/http")
func Sink() {}
func paint(w http.ResponseWriter, r *http.Request){ Sink() }
func main(){_ = os.ReadFile; _ = ioutil.ReadFile;
`
	const serve = `mux:=http.NewServeMux(); mux.HandleFunc("/ok",paint); http.ListenAndServe(":8080",mux)}`
	for _, tc := range []struct {
		name, setup, status string
		endings             []string
	}{
		{"both-continue", `_,e:=ioutil.ReadFile("a"); if e!=nil { _=e };`, "TRUE", []string{`"a"=success: selected call reached`, `"a"=error: selected call reached`}},
		{"only-error-continues", `_,e:=os.ReadFile("a"); if e==nil { return };`, "UNKNOWN", []string{`"a"=success: path ended`, `"a"=error: selected call reached`}},
		{"nested", `_,e:=ioutil.ReadFile("a"); if e==nil { _,e=os.ReadFile("b"); if e!=nil{return} };`, "UNKNOWN", []string{`"a"=error: selected call reached`, `"a"=success, "b"=success: selected call reached`, `"a"=success, "b"=error: path ended`}},
		{"unknown-bytes", `b,e:=os.ReadFile("a"); if e!=nil{return}; if len(b)==0 {return};`, "UNKNOWN", []string{`"a"=success:`, `"a"=error: path ended`}},
		{"success-non-nil", `b,e:=os.ReadFile("a"); if e==nil && b==nil{return};`, "TRUE", []string{`"a"=success: selected call reached`, `"a"=error: selected call reached`}},
		{"success-non-nil-ioutil", `b,e:=ioutil.ReadFile("a"); if e==nil && nil==b{return};`, "TRUE", []string{`"a"=success: selected call reached`}},
		{"partial-read-unknown", `b,e:=os.ReadFile("a"); if e!=nil && b==nil{return};`, "UNKNOWN", []string{`"a"=success: selected call reached`, `"a"=error: An unresolved branch`}},
		{"unknown-allocation-length", `b,e:=os.ReadFile("a"); if e==nil { _=make([]byte,len(b)) };`, "UNKNOWN", []string{`"a"=success: Byte slice allocation size is unknown`, `"a"=error: selected call reached`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+tc.setup+serve)
			got := (OperationReachable{}).Check(context.Background(), s, req)
			if got.Status != tc.status || got.Basis.HTTPPath != nil {
				t.Fatalf("status %s, basis %+v", got.Status, got.Basis)
			}
			for _, ending := range tc.endings {
				if !strings.Contains(got.Basis.Reason, ending) {
					t.Fatalf("missing %q in %s", ending, got.Basis.Reason)
				}
			}
			if tc.name == "unknown-bytes" && strings.Contains(got.Basis.Reason, "selected call reached") {
				t.Fatal(got.Basis.Reason)
			}
		})
	}
}
