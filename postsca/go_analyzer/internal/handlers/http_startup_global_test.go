package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartupGlobalAndPrintf(t *testing.T) {
	const prefix = `package main
import ("fmt"; "net/http"; "os")
var ready bool
type config struct{ ok bool }
var current *config
type label int
func (label) String() string { panic("formatter") }
func set(v bool) {ready=v; current=&config{ok:v}}
func enabled()bool{return current.ok && ready}
func Sink(){}
func paint(w http.ResponseWriter,r *http.Request){Sink()}
func main(){_ = fmt.Printf; _=os.ReadFile;
`
	const serve = `;mux:=http.NewServeMux(); mux.HandleFunc("/",paint); http.ListenAndServe(":8080",mux)}`
	for _, tc := range []struct{ name, setup, extra, want, reason string }{
		{"globals-in-helper", `set(false);set(true);if !enabled(){return}`, "", "TRUE", ""},
		{"last-write-wins", `set(true);set(false);if ready{return}; if current.ok{return}`, "", "TRUE", ""},
		{"shadowed-local", `set(true);{ready:=false;if ready{return}}; if !ready{return}`, "", "TRUE", ""},
		{"escaped-slot", `set(true); if !ready{return}`, `func outside()*bool{return &ready}`, "UNKNOWN", "address escape"},
		{"branch-isolation", `_,e:=os.ReadFile("flag");set(e==nil); if !ready{return}`, "", "UNKNOWN", `"flag"=error: path ended`},
		{"printf-warning", `fmt.Printf("warning"); fmt.Printf("value %d %s",3,"ok")`, "", "TRUE", ""},
		{"printf-return-error", `_,e:=fmt.Printf("notice");if e!=nil{return}`, "", "UNKNOWN", "unresolved branch"},
		{"printf-byte-count", `n,_:=fmt.Printf("notice");if n!=6{return}`, "", "UNKNOWN", "unresolved branch"},
		{"printf-formatter", `fmt.Printf("%v",label(1))`, "", "UNKNOWN", "formatting method"},
		{"printf-argument-side-effects", `f:=func()string{set(true);return "v"}; fmt.Printf("%s",f());if !ready{return}`, "", "TRUE", ""},
		{"served-value", `set(true);inner:=http.NewServeMux();inner.HandleFunc("/",func(w http.ResponseWriter,r *http.Request){if ready{Sink()}});http.ListenAndServe(":8080",inner);return`, "", "UNKNOWN", "execution scope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+tc.setup+serve+"\n"+tc.extra)
			got := (OperationReachable{}).Check(context.Background(), s, req)
			if got.Status != tc.want || !strings.Contains(got.Basis.Reason, tc.reason) {
				t.Fatalf("status %s, reason %s", got.Status, got.Basis.Reason)
			}
		})
	}
}

func TestQualifiedStartupGlobal(t *testing.T) {
	const source = `package main
import ("net/http";"example.org/http-path-test/settings")
func Sink(){}
func paint(w http.ResponseWriter,r *http.Request){Sink()}
func main(){settings.Active=true; mux:=http.NewServeMux();mux.HandleFunc("/",paint);http.ListenAndServe(":8080",mux)}
`
	s, req, file := httpTestSession(t, source)
	dir := filepath.Join(filepath.Dir(file), "settings")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "settings.go"), []byte("package settings\nvar Active bool\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m := analyzeHTTPPath(context.Background(), s, req.Condition.Binding)
	if m.hit == nil {
		t.Fatal(m.blocked)
	}
}
