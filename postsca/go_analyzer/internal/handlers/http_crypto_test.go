package handlers

import (
	"context"
	"strings"
	"testing"
)

func TestCryptoStartupPaths(t *testing.T) {
	const prefix = `package main
import ("crypto/aes"; "crypto/rand"; "io"; "net/http"; "os"; "strings")
func Sink(){}
func paint(w http.ResponseWriter,r *http.Request){Sink()}
func start(){ _=aes.NewCipher; _=rand.Read; _=io.ReadFull; _=os.ReadFile; _=strings.NewReader;
`
	const suffix = `mux:=http.NewServeMux(); mux.HandleFunc("/",paint); http.ListenAndServe(":8080",mux)}
func main(){start()}
`
	for _, tc := range []struct{ name, setup, extra, want, reason string }{
		{"aes16", `b,e:=aes.NewCipher(make([]byte,16)); if b==nil || e!=nil{return};`, "", "TRUE", ""},
		{"aes24", `f:=aes.NewCipher; b,e:=f(make([]byte,24)); if b==nil || e!=nil{return};`, "", "TRUE", ""},
		{"aes32", `_,e:=aes.NewCipher(make([]byte,32)); if e!=nil{return};`, "", "TRUE", ""},
		{"aes-invalid", `b,e:=aes.NewCipher([]byte("short")); if b!=nil || e==nil{return};`, "", "TRUE", ""},
		{"aes-unknown", `k,e:=os.ReadFile("k"); if e==nil { _,e=aes.NewCipher(k); if e!=nil{return} };`, "", "UNKNOWN", "AES key length invalid: path ended"},
		{"reader-alias", `r:=rand.Reader;k:=make([]byte,32); n,e:=io.ReadFull(r,k); if n!=32 || e!=nil{return};`, "", "TRUE", ""},
		{"zero", `n,e:=io.ReadFull(nil,make([]byte,0)); if n!=0 || e!=nil{return};`, "", "TRUE", ""},
		{"different-reader", `_,_=io.ReadFull(strings.NewReader("a"),make([]byte,8));`, "", "UNKNOWN", "reader is not established"},
		{"reader-may-change", `_,_=io.ReadFull(rand.Reader,make([]byte,8));`, `func replace(){rand.Reader=strings.NewReader("a")}`, "UNKNOWN", "reader is not established"},
		{"reader-address", `_,_=io.ReadFull(rand.Reader,make([]byte,8));`, `func address()*io.Reader{return &rand.Reader}`, "UNKNOWN", "reader is not established"},
		{"existing-buffer", `b:=[]byte("before"); alias:=b; _,_=io.ReadFull(rand.Reader,b); if string(alias)!="before"{return};`, "", "UNKNOWN", "aliased byte contents"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+tc.setup+suffix+tc.extra)
			got := (OperationReachable{}).Check(context.Background(), s, req)
			if got.Status != tc.want || !strings.Contains(got.Basis.Reason, tc.reason) {
				t.Fatalf("status %s, reason %s", got.Status, got.Basis.Reason)
			}
		})
	}
}
