package handlers

import (
	"go/types"
	"strings"
	"testing"
)

func TestConfigurationFileLineSource(t *testing.T) {
	const source = `package main
import ("os";"strings")
type options struct { Names []string TAG; Other int }
func collect(names []string) int { return len(names) }
func lines(paths []string) []string {
 var result []string
 for _,path:=range paths {
  data,e:=os.ReadFile(path)
  if e!=nil {result=append(result,path)}
  parts:=strings.Split(string(data),"\n")
  for _,v:=range parts {
   v=strings.TrimSpace(v)
   if v=="" || strings.HasPrefix(v,"#") {continue}
   result=append(result,v)
  }
 }
 return result
}
func(c *options) prepare(){
 values:=lines(c.Names)
 n:=collect(values)
 _=n
}
func(c *options) overwritten(){c.Names=nil; values:=lines(c.Names); n:=collect(values); _=n}
func(c *options) clear(){c.Names=nil}
func(c *options) different(){c.Other=1}
func(c *options) forwarded(){c.different(); c.prepare()}
func(c *options) indirectOverride(){c.clear(); c.prepare()}
func dead(){(&options{}).prepare()}
func main(){ if false {dead()} }
`
	for _, tc := range []struct {
		name, old, repl string
		matched         bool
	}{
		{"from-file", "", "", true},
		{"different-bytes", "string(data)", "string(data[:0])", false},
		{"extra-filter", `v=="" || strings.HasPrefix(v,"#")`, `v!="example.test"`, false},
		{"matching-prefix", `HasPrefix(v,"#")`, `HasPrefix(v,"(")`, false},
		{"different-value", "append(result,v)", "append(result,path)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.ReplaceAll(source, "TAG", "\x60yaml:\"names\"\x60")
			if tc.old != "" {
				data = strings.Replace(data, tc.old, tc.repl, 1)
			}
			s, _, _ := httpTestSession(t, data)
			roots, all, err := s.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			scope := roots[0].Types.Scope()
			defs := propertyFunctions(all)
			uses := hostUseIndex(defs)
			opts := scope.Lookup("options").Type()
			prepare, _, _ := types.LookupFieldOrMethod(types.NewPointer(opts), false, roots[0].Types, "prepare")
			names := opts.Underlying().(*types.Struct).Field(0)
			for _, use := range uses[prepare.(*types.Func)] {
				if recv := use.fn.fn.Signature().Recv(); recv != nil {
					ok := preservedConfigField(use.fn, recv, names, use.fn.decl.Body.Pos(), use.call.Pos(), defs, 4)
					if ok != (use.fn.fn.Name() == "forwarded") {
						t.Fatalf("incorrect forwarding through %s", use.fn.fn.Name())
					}
				}
			}
			if uses.onMainPath(scope.Lookup("dead").(*types.Func), 3) {
				t.Fatal("unreachable configuration source")
			}
			for _, u := range uses[scope.Lookup("collect").(*types.Func)] {
				source := fileListFeeder(s, u, 0, defs, "(")
				if (source != nil) != (u.fn.fn.Name() == "prepare" && tc.matched) {
					t.Fatalf("incorrect source for %s", u.fn.fn.Name())
				}
				if source != nil && (source.Setting != "names" || len(source.Evidence) != 3) {
					t.Fatal("missing source binding")
				}
			}
		})
	}
}
