package handlers

import (
	"go/ast"
	"go/types"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/types/typeutil"
)

func TestBoundSMTPRecipient(t *testing.T) {
	const fixture = `package main
import "errors"
type Session interface{Rcpt(string)error; Mail(string)error}
type Backend interface{NewSession()(Session,error)}
type server struct{Backend Backend}
func NewServer(b Backend)*server{return &server{Backend:b}}
type backend struct{service *server}
func (b *backend) Init(){b.service=NewServer(b)}
func (b *backend) NewSession()(Session,error){return &endpoint{},nil}
type endpoint struct{state *int; utf8 bool}
func state()(*int,error){var v int;return &v,nil}
func(e *endpoint) setup()error{v,err:=state();if err!=nil{return err};e.state=v;return nil}
func(e *endpoint) Mail(v string)error{return e.setup()}
func(e *endpoint) Rcpt(v string)error{if e.state==nil{if err:=e.setup();err!=nil{return err}};return e.deliver(v)}
func plain(s string)bool{for _,ch:=range s{if ch>127{return false}};return true}
func(e *endpoint) deliver(v string)error{if !plain(v)&&!e.utf8{return errors.New("encoding")};consume(v);return nil}
func consume(string){}
func main(){}
`
	for _, tc := range []struct {
		name, from, to string
		accepted       bool
	}{
		{"ordinary delivery", "", "", true},
		{"additional filter", "consume(v);", `if v!="office" {return errors.New("restricted")};consume(v);`, false},
		{"different receiver", "return e.deliver(v)", "return (&endpoint{}).deliver(v)", false},
		{"altered value", "return e.deliver(v)", `return e.deliver(v+"x")`, false},
		{"absent state", "e.state=v", "_=v", false},
		{"unregistered", "b.service=NewServer(b)", "_=NewServer(b)", false},
		{"replaced backend", "b.service=NewServer(b)", "b.service=NewServer(b);b.service.Backend=nil", false},
		{"narrow character limit", "ch>127", "ch>64", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := fixture
			if tc.from != "" {
				source = strings.Replace(source, tc.from, tc.to, 1)
			}
			s, _, _ := httpTestSession(t, source)
			roots, all, err := s.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			pkg := roots[0]
			defs := propertyFunctions(all)
			ctor := pkg.Types.Scope().Lookup("NewServer").(*types.Func)
			delete(defs, ctor) // Production applications import the SMTP constructor.
			image := &executableInventory{names: map[string]bool{}}
			var deliver propertyFunction
			for f, owner := range defs {
				if f.Signature().Recv() != nil {
					r := types.TypeString(f.Signature().Recv().Type(), func(*types.Package) string { return "" })
					image.names[f.Pkg().Path()+".("+r+")."+f.Name()] = true
				}
				if f.Name() == "deliver" {
					deliver = owner
				}
			}
			var call *ast.CallExpr
			for n := range ast.Preorder(deliver.decl.Body) {
				c, ok := n.(*ast.CallExpr)
				if ok && typeutil.StaticCallee(pkg.TypesInfo, c) == pkg.Types.Scope().Lookup("consume") {
					call = c
				}
			}
			if call == nil {
				t.Fatal("missing fixture operation")
			}
			if len(smtpInputSources(s, pkg).grammar) != 0 {
				t.Fatal("unknown library acquired the audited parser contract")
			}
			// Isolate application-side composition from the pinned library receipt.
			src := smtpSources{server: ctor, session: pkg.Types.Scope().Lookup("Session").Type().Underlying().(*types.Interface),
				grammar: make([]protocol.Evidence, 3)}
			result := src.recipientSource(s, deliver, 0, call, defs, hostUseIndex(defs, ctor), image)
			if (result != nil) != tc.accepted {
				t.Fatalf("recipient source = %+v, want %v", result, tc.accepted)
			}
			if result != nil && (len(result.Evidence) < 10 || result.Evidence[len(result.Evidence)-1].Line != pkg.Fset.Position(call.Lparen).Line) {
				t.Fatal("missing operation or transaction evidence")
			}
		})
	}
}
