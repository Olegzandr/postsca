package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTTPSliceRegistration(t *testing.T) {
	const prefix = `package main
type Group struct{name string; entries []string}
type Registry struct{groups []*Group}
func(r *Registry) add(name, entry string){
	for _,g:=range r.groups {if g.name==name {g.entries=append(g.entries,entry);return}}
	r.groups=append(r.groups,&Group{name:name,entries:[]string{entry}})
}

func Sink(){}
func inspect(r *Registry){for _,g:=range r.groups {for _,e:=range g.entries{if e=="find" {Sink();return}}}}
`
	for _, tc := range []struct {
		name, body string
		hit        bool
		block      string
	}{
		{"initial-empty", "r:=&Registry{};inspect(r)", false, ""},
		{"two-groups-and-repeated-add", "r:=&Registry{};r.add(\"a\",\"one\");r.add(\"b\",\"two\");r.add(\"b\",\"find\");inspect(r)", true, ""},
		{"other-registry", "r:=&Registry{};other:=&Registry{};other.add(\"a\",\"find\");r.add(\"a\",\"one\");inspect(r)", false, ""},
		{"saved-range-length", `xs:=[]string{"one"};for _,v:=range xs{xs=append(xs,"find");if v=="find"{Sink()}}`, false, ""},
		{"shared-header", `xs:=[]string{"one"};old:=xs;xs=append(xs,"two");old=append(old,"find");Sink()`, false, "aliased slice header"},
		{"unknown-field", `var r *Registry;inspect(r)`, false, "has not been established"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+"func main(){"+tc.body+"}")
			m := analyzeArgumentPath(context.Background(), s, req.Condition.Binding, true)
			if (m.hit != nil) != tc.hit || tc.block == "" && m.blocked != "" || tc.block != "" && !strings.Contains(m.blocked, tc.block) {
				t.Fatalf("hit=%t, blocked=%q", m.hit != nil, m.blocked)
			}
		})
	}
}

func TestHTTPInitSliceState(t *testing.T) {
	const root = `package main
import "example.org/list"
func main(){list.Add("first");list.Add("second");list.Check()}`
	const lib = `package list
type Registry struct{items []string}
var Current *Registry
func init(){Current=&Registry{}; EXTRA }
func Add(s string){r:=Current;r.items=append(r.items,s)}
func Sink(){}
func Check(){for _,v:=range Current.items{if v=="second"{Sink()}}}`
	for _, tc := range []struct {
		name, extra string
		wantHit     bool
	}{
		{"untouched-in-init", "", true},
		{"helper-writes-in-init", `Add("seed")`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, file := httpTestSession(t, root)
			dir := filepath.Dir(file)
			if err := os.Mkdir(filepath.Join(dir, "lib"), 0755); err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string]string{
				"go.mod":      "module example.org/http-path-test\n\ngo 1.26\nrequire example.org/list v0.0.0\nreplace example.org/list => ./lib\n",
				"lib/go.mod":  "module example.org/list\n\ngo 1.26\n",
				"lib/list.go": strings.Replace(lib, "EXTRA", tc.extra, 1),
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			req.Condition.Binding.Module, req.Condition.Binding.Package = "example.org/list", "example.org/list"
			m := analyzeArgumentPath(context.Background(), s, req.Condition.Binding, true)
			if (m.hit != nil) != tc.wantHit || !tc.wantHit && m.blocked == "" {
				t.Fatalf("hit=%t, blocked=%q", m.hit != nil, m.blocked)
			}
		})
	}
}
