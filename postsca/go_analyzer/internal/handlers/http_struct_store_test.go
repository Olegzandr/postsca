package handlers

import (
	"context"
	"strings"
	"testing"
)

func TestStructFieldStorage(t *testing.T) {
	const prefix = `package main
import "net/http"
type box struct{active bool; n int}
func (b *box) set(v bool){b.active=v}
func (b box) flag()bool{return b.active}
func change(b box){b.active=false}
func pair()(b box,p *box){b.active=true;p=&b;return}
func Sink(){}
func paint(w http.ResponseWriter,r *http.Request){Sink()}
func main(){`
	const suffix = `;mux:=http.NewServeMux(); mux.HandleFunc("/",paint); http.ListenAndServe(":8080",mux)}`
	for _, tc := range []struct {
		name, setup string
		hit         bool
	}{
		{"pointer-alias", `p:=new(box); other:=p; other.set(true); if !p.active{return}`, true},
		{"distinct-instances", `p:=&box{active:false}; q:=&box{active:false}; p.active=true; if q.active{return}; if !p.active{return}`, true},
		{"value-copy", `b:=box{active:true}; c:=b; c.active=false; change(b); if c.active || !b.active{return}`, true},
		{"named-results", `b,p:=pair();p.active=false;if !b.active{return}`, true},
		{"value-receiver-snapshot", `p:=&box{active:true}; first:=p.flag; p.active=false; if !first() || p.flag(){return}`, true},
		{"addressed-local", `var b box; p:=&b; p.active=true; if !b.active{return}`, true},
		{"right-side-rebinds-pointer", `a:=&box{n:0}; b:=&box{n:0}; p:=a; rhs:=func()int{p=b;return 7}; p.n=rhs(); if a.n!=7 || b.n!=0{return}`, true},
		{"value-slot-reassigned-in-rhs", `b:=box{active:false}; rhs:=func()int{b=box{active:true};return 7}; b.n=rhs(); if b.n!=7 || !b.active{return}`, true},
		{"nil-pointer", `var p *box; p.active=true`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+tc.setup+suffix)
			m := analyzeHTTPPath(context.Background(), s, req.Condition.Binding)
			if (m.hit != nil) != tc.hit || !tc.hit && m.blocked == "" {
				t.Fatalf("reached=%t, reason %q", m.hit != nil, m.blocked)
			}
		})
	}
}

func TestWriteFileStartupPaths(t *testing.T) {
	const prefix = `package main
import ("io/ioutil";"os";"net/http")
func Sink(){}
func paint(w http.ResponseWriter,r *http.Request){Sink()}
func main(){_=os.WriteFile;_=ioutil.WriteFile;`
	const suffix = `;mux:=http.NewServeMux(); mux.HandleFunc("/",paint); http.ListenAndServe(":8080",mux)}`
	for _, tc := range []struct {
		name, setup, status string
		endings             []string
	}{
		{"either-continues", `e:=ioutil.WriteFile("a",nil,0600); if e!=nil{_=e}`, "TRUE", []string{`WriteFile "a"=error: selected call reached`, `WriteFile "a"=success: selected call reached`}},
		{"only-error", `if os.WriteFile("a",nil,0600)==nil{return}`, "UNKNOWN", []string{`WriteFile "a"=success: path ended`, `WriteFile "a"=error: selected call reached`}},
		{"two-writes", `if ioutil.WriteFile("a",nil,0600)==nil{if os.WriteFile("b",nil,0600)!=nil{return}}`, "UNKNOWN", []string{`"a"=error: selected call reached`, `"a"=success, WriteFile "b"=success: selected call reached`, `"a"=success, WriteFile "b"=error: path ended`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+tc.setup+suffix)
			got := (OperationReachable{}).Check(context.Background(), s, req)
			if got.Status != tc.status {
				t.Fatalf("%s: %s", got.Status, got.Basis.Reason)
			}
			for _, end := range tc.endings {
				if !strings.Contains(got.Basis.Reason, end) {
					t.Fatal(got.Basis.Reason)
				}
			}
		})
	}
}
