package program

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/packages"
)

func TestPassiveInitializationOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, declarations string
		passive            bool
	}{
		{"private-storage", "var dst []int; func init(){dst = append(dst, 7)}", true},
		{"literal-byte-slice", "var dst = []byte(\"fixture\")", true},
		{"byte-slice-call", "func read() string {panic(0)}; var dst = []byte(read())", false},
		{"foreign-storage", "var storage = []int{1}; var dst = storage; func init(){dst = append(dst, 7)}", false},
		{"aliased-zero-storage", "var storage []int; var dst = storage; func init(){dst = append(dst, 7)}", false},
		{"shadowed-append", "var dst []int; func append(dst []int, v int) []int {panic(v)}; func init(){ dst = append(dst, 7) }", false},
		{"indirect-field-write", "type Record struct{N int}; var p *Record; func init(){p.N=1}", false},
		{"method-named-init", "type R int; func (R) init(){panic(0)}", true},
		{"embedded-storage", "//go:embed sample.txt\n\nvar contents []byte; func init(){contents=append(contents, 7)}", false},
		{"linker-alias", "//go:linkname alias fixture.external\nvar alias int; func init(){alias=7}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "fixture.go", "package fixture\n"+tc.declarations, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			files := []*ast.File{f}
			info := &types.Info{
				Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{},
				Types: map[ast.Expr]types.TypeAndValue{}, Selections: map[*ast.SelectorExpr]*types.Selection{},
			}
			p, err := new(types.Config).Check("example.org/fixture", fset, files, info)
			if err != nil {
				t.Fatal(err)
			}
			_, unsupported := PassiveInitialization(&packages.Package{TypesInfo: info, Types: p, Syntax: files})
			if (unsupported == nil) != tc.passive {
				t.Fatalf("passive=%t, first unverified expression/statement: %T", tc.passive, unsupported)
			}
		})
	}
}
