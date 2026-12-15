package handlers

import (
	"context"
	"strings"
	"testing"
)

func TestMakeByteSlicePath(t *testing.T) {
	const prefix = `package main
import ("os"; "net/http")
func Sink(){}
func paint(w http.ResponseWriter,r *http.Request){Sink()}
func start(n,c int){_ = os.Getenv;
`
	const suffix = `mux:=http.NewServeMux(); mux.HandleFunc("/",paint); http.ListenAndServe(":8080",mux)}`
	for _, tc := range []struct {
		name, body, args, blocker string
	}{
		{"empty", `b:=make([]byte,n); if b==nil || len(b)!=0 || cap(b)!=0{return};`, "0,0", ""},
		{"passed-length", `b:=make([]byte,n); if len(b)!=n || cap(b)!=n{return};`, "64,0", ""},
		{"explicit-capacity", `type Buffer []byte; b:=make(Buffer,n,c); if len(b)!=3 || cap(b)!=8{return};`, "3,8", ""},
		{"negative", `_=make([]byte,n);`, "-1,0", "allocation size"},
		{"capacity-too-small", `_=make([]byte,n,c);`, "4,2", "capacity is smaller"},
		{"unknown-size", `b,_:=os.ReadFile("a"); _=make([]byte,len(b));`, "0,0", "successful read"},
		{"shadowed-make", `make:=func(n int)[]byte{return []byte("app")}; if string(make(n))!="app"{return};`, "2,0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+tc.body+suffix+"\nfunc main(){start("+tc.args+")}")
			m := analyzeHTTPPath(context.Background(), s, req.Condition.Binding)
			if (m.hit != nil) != (tc.blocker == "") || !strings.Contains(m.blocked, tc.blocker) {
				t.Fatalf("reached=%t, reason=%q", m.hit != nil, m.blocked)
			}
		})
	}
}
