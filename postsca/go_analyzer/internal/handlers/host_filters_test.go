package handlers

import (
	"go/ast"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/types/typeutil"
)

func TestHostnameCallerFilters(t *testing.T) {
	const source = `package main
import "strings"
type Options struct{ Extended bool }
func collect(s string) error { return nil }
func check(v string) bool { for _, r := range v { if r > 127 { return false } }; return true }
func conditional(v string, o Options) error { if !check(v) && !o.Extended { return nil }; return collect(v) }
func inline(v string, o Options) error { if !o.Extended { for _, r := range v { if r >= 129 { return nil } } }; return collect(v) }
func unrelated(v, other string, o Options) error { if !check(other) && !o.Extended { return nil }; return collect(v) }
func changed(v string, o Options) error { if !check(v) && !o.Extended { return nil }; v = "mail.test"; return collect(v) }
func later(v string, o Options) error { err := collect(v); if !check(v) && !o.Extended { return nil }; return err }
func fields(line string) (err error) {
 if !strings.HasPrefix(line, "(") { return nil }
 section, rest, ok := strings.Cut(line[1:], ")")
 if !ok || rest == "" { return nil }
 for _, token := range strings.Split(section, ",") {
  if token == "" { continue }
  host := strings.TrimPrefix(token, ".")
  if err = collect(host); err != nil { return err }
 }
 return nil
}
func restricted(line string) {
 for _, h := range strings.Split(line,",") {
  if h != "example.test" { continue }
  collect(h)
 }
}
func rewritten(line string) {
 for _, h := range strings.Split(line,",") {
  v:=strings.TrimPrefix(h,"."); v="other.test"; collect(v)
 }
}
func main(){}
`
	session, _, _ := httpTestSession(t, source)
	roots, all, err := session.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pkg := roots[0]
	collect := pkg.Types.Scope().Lookup("collect")
	defs := propertyFunctions(all)
	found := map[string][]hostLocalRule{}
	for _, owner := range defs {
		for node := range ast.Preorder(owner.decl.Body) {
			call, ok := node.(*ast.CallExpr)
			if ok && typeutil.StaticCallee(pkg.TypesInfo, call) == collect {
				found[owner.fn.Name()] = hostLocalRules(session, owner, call, call.Args[0], defs)
			}
		}
	}
	for method, max := range map[string]int64{"conditional": 127, "inline": 128} {
		rs := found[method]
		if len(rs) != 1 || rs[0].WhenFalse != "o.Extended" || rs[0].MaxRune == nil || *rs[0].MaxRune != max {
			t.Errorf("%s: wrong conditional repertoire: %+v", method, rs)
		}
	}
	for _, name := range []string{"unrelated", "changed", "later", "rewritten"} {
		if rs, ok := found[name]; !ok || len(rs) > 0 {
			t.Errorf("%s: projected an unrelated or overwritten value: %+v", name, rs)
		}
	}
	rs := found["fields"]
	if len(rs) != 1 || rs[0].Framing == nil || *rs[0].Framing != (hostFraming{"(", ")", 0}) ||
		rs[0].Separator != "," || rs[0].TrimPrefix != "." || !rs[0].SkipEmpty {
		t.Fatalf("configuration field not traced to its caller: %+v", rs)
	}
	if rs := found["restricted"]; len(rs) != 1 || rs[0].Framing != nil {
		t.Fatal("an extra guard must prevent a complete parser-entry receipt")
	}
}

func TestBoundConfigurationField(t *testing.T) {
	const parser = `package main
import ("strings"; "os")
var _ = os.Getpid
func Sink(s string) error { return nil }
func parse(line string) (err error) {
 if !strings.HasPrefix(line, "(") { return nil }
 section, rest, ok := strings.Cut(line[1:], ")")
 if !ok || rest == "" { return nil }
 for _, token := range strings.Split(section, ",") {
  if token == "" { continue }
  host := strings.TrimPrefix(token, ".")
  if err = Sink(host); err != nil { return err }
 }
 return nil
}
`
	for _, tc := range []struct{ name, input, want string }{
		{"constant", `"(.mail.example,unused.test)on"`, "mail.example"},
		{"incomplete", `"(.mail.example)"`, ""},
		{"symbolic-input", `os.Args[1]`, ""},
		{"unknown-earlier-iteration", `"(,mail.example)on"`, ""},
		{"extra-guard", `"(mail.example)on"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := parser + "func main(){ parse(" + tc.input + ") }"
			if tc.name == "extra-guard" {
				source = strings.Replace(source, "if err = Sink", "if host != \"other.test\" { continue }; if err = Sink", 1)
			}
			s, _, _ := httpTestSession(t, source)
			roots, all, err := s.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			sink := roots[0].Types.Scope().Lookup("Sink").(*types.Func)
			entries := entryHostInputs(s, all, map[*types.Func][3]string{sink: {netModule, netModule + "/idna", "ToASCII"}})
			symbolic := tc.name == "symbolic-input"
			if (len(entries) == 1) != (tc.want != "" || symbolic) {
				t.Fatalf("unexpected set of proven configuration values: %+v", entries)
			}
			for _, entry := range entries {
				if entry.Text != tc.want || len(entry.Evidence) < 4 || symbolic && (entry.ArgIndex != 1 || entry.Class != dnsWireClass) {
					t.Fatal("lost the configuration field value or its origin")
				}
			}
		})
	}
}

func TestMailboxParserSource(t *testing.T) {
	const src = `package main
import "strings"
type Session interface{ Rcpt(string, int) error; Mail(string, int) error }
type parser struct{ s string }
func (p *parser) peek() (byte,bool) { if len(p.s)==0 { return 0,false }; return p.s[0],true }
func (p *parser) advance(){ p.s=p.s[1:] }
func (p *parser) parseMailbox()(string,error){
 var b strings.Builder
 b.WriteString("user")
 b.WriteByte('@')
 for {
  ch,ok:=p.peek()
  if !ok { break }
  if ch==' ' || ch=='\t' { break }
  p.advance()
  b.WriteByte(ch)
 }
 if strings.HasSuffix(b.String(),"@"){return "",nil}
 return b.String(),nil
}

func (p *parser) path()(string,error){ v,err:=p.parseMailbox(); if err!=nil{return "",err}; return v,nil }
func dispatch(p *parser,s Session){
 v,err:=p.path()
 if err==nil{ s.Rcpt(v,0) }
 v="other.test"; s.Mail(v,0)
}
type endpoint struct{}
func (e *endpoint) Mail(v string,_ int)error{return nil}
func (e *endpoint) Rcpt(v string,_ int)error{return e.handle(v)}
func (e *endpoint) handle(v string)error{return nil}
func main(){}
`
	s, _, _ := httpTestSession(t, src)
	roots, all, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pkg := roots[0]
	defs := propertyFunctions(all)
	byName := map[string]propertyFunction{}
	for fn, owner := range defs {
		byName[fn.Name()] = owner
	}
	mailbox := byName["parseMailbox"]
	if stops, _ := mailboxDomainBytes(s, mailbox); len(stops) != 2 {
		t.Fatal("the selected mailbox loop did not produce its two delimiters")
	}
	if !mailboxResult(defs, byName["path"].fn, mailbox.fn, 0) {
		t.Fatal("the address returned by the parser was lost in its forwarding function")
	}
	sources := smtpInputSources(s, pkg)
	suffix, ok := sources.rules["Rcpt"]
	if !ok || len(sources.rules) != 1 || len(suffix.StopBytes) != 2 || suffix.StopBytes[0] != 9 || suffix.StopBytes[1] != 32 {
		t.Fatalf("parsed and overwritten callback arguments were conflated: %+v", sources.rules)
	}
	receiver := types.NewPointer(pkg.Types.Scope().Lookup("endpoint").Type())
	handle, _, _ := types.LookupFieldOrMethod(receiver, false, pkg.Types, "handle")
	rules := sources.callerRules(s, defs[handle.(*types.Func)], 0, defs)
	if len(rules) != 1 || rules[0].Callback != "Rcpt" || len(rules[0].Evidence) != 3 {
		t.Fatalf("missing typed callback on the same receiver: %+v", rules)
	}
}

func TestSymbolicHostnameFilters(t *testing.T) {
	const prefix = `package main
import "os"
func Sink(s string){}
func permitted(s string)bool{for _,ch:=range s{if ch>127{return false}};return true}
`
	for _, tc := range []struct {
		name, body string
		pass       bool
	}{
		{"inline", "for _,ch:=range s{if ch>127{return}}; Sink(s)", true},
		{"predicate", "if !permitted(s){return};Sink(s)", true},
		{"narrower", "for _,ch:=range s{if ch>60{return}}; Sink(s)", false},
		{"additional-allowlist", `if !permitted(s){return};if s!="ordinary.test"{return}; Sink(s)`, false},
		{"reread", "if !permitted(s){return};Sink(os.Args[1])", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := httpTestSession(t, prefix+"func main(){s:=os.Args[1];"+tc.body+"}")
			roots, all, err := s.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			sink := roots[0].Types.Scope().Lookup("Sink").(*types.Func)
			entries := entryHostInputs(s, all, map[*types.Func][3]string{sink: {netModule, netModule + "/idna", "ToUnicode"}})
			if (len(entries) == 1) != tc.pass {
				t.Fatalf("incorrect symbolic reachability: %+v", entries)
			}
			for _, entry := range entries {
				if entry.Class != dnsWireClass || entry.ArgIndex != 1 || entry.Text != "" {
					t.Fatal("missing symbolic source")
				}
			}
		})
	}
}
