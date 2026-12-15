package main

import (
	"context"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// Typed local APIs isolate the transfer contract from module applicability.
// Real dependency bodies are exercised by TestRealControlFixtures.
func testForwarding(t *testing.T, body string, index int) Forwarding {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":             "module example.org/forward-test\n\ngo 1.26.0\nrequire (\n sigs.k8s.io/yaml v1.1.0\n gopkg.in/yaml.v2 v2.2.7\n)\nreplace sigs.k8s.io/yaml => ./wrapper\nreplace gopkg.in/yaml.v2 => ./target\n",
		"main.go":            "package main\nimport y \"sigs.k8s.io/yaml\"\nfunc main(){_,_=y.YAMLToJSON([]byte(\"key: value\"))}\n",
		"wrapper/go.mod":     "module sigs.k8s.io/yaml\n\ngo 1.26.0\nrequire gopkg.in/yaml.v2 v2.2.7\n",
		"wrapper/wrapper.go": "package yaml\nimport y \"gopkg.in/yaml.v2\"\n" + body,
		"target/go.mod":      "module gopkg.in/yaml.v2\n\ngo 1.26.0\n",
		"target/target.go":   "package yaml\nfunc Unmarshal(b []byte,out interface{})error{return nil}\nfunc UnmarshalStrict(b []byte,out interface{})error{return nil}\n",
	}
	for name, text := range files {
		writeFile(t, filepath.Join(dir, name), text)
	}
	session := program.NewSession(protocol.ProjectRef{Directory: dir, Package: "."})
	_, byPath, err := session.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	loaded := []*packages.Package{byPath[wrapperPath], byPath["gopkg.in/yaml.v2"]}
	prog, roots := ssautil.Packages(loaded, ssa.SanityCheckFunctions)
	prog.Build()
	var wrapper, target *ssa.Package
	for _, p := range roots {
		if p.Pkg.Path() == wrapperPath {
			wrapper = p
		} else if p.Pkg.Path() == "gopkg.in/yaml.v2" {
			target = p
		}
	}
	req := requestFor(dir)
	req.ArgumentIndex = index
	return verifyForwarding(evidenceSource{session, prog.Fset}, wrapper, target, req)
}
func TestWrapperIdentityAndPathAreBothRequired(t *testing.T) {
	entry := `func YAMLToJSON(b []byte)([]byte,error){return helper(b,nil,y.Unmarshal)}`
	helper := `func helper(b []byte,x interface{},f func([]byte,interface{})error)([]byte,error){var out interface{};return nil,f(b,&out)}`
	for _, tc := range []struct {
		name, body string
		index      int
		want       bool
	}{
		{"identity", entry + "\n" + helper, 0, true},
		{"wrong_index", entry + "\n" + helper, 1, false},
		{"guarded_entry", `var enabled bool;func YAMLToJSON(b []byte)([]byte,error){if !enabled{return nil,nil};return helper(b,nil,y.Unmarshal)}` + "\n" + helper, 0, false},
		{"guarded_helper", entry + "\n" + `var enabled bool;func helper(b []byte,x interface{},f func([]byte,interface{})error)([]byte,error){if !enabled{return nil,nil};var out interface{};return nil,f(b,&out)}`, 0, false},
		{"mutated_bytes", `func YAMLToJSON(b []byte)([]byte,error){b[0]='x';return helper(b,nil,y.Unmarshal)}` + "\n" + helper, 0, false},
		{"different_parser", `func YAMLToJSON(b []byte)([]byte,error){return helper(b,nil,y.UnmarshalStrict)}` + "\n" + helper, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := testForwarding(t, tc.body, tc.index)
			if result.OK != tc.want {
				t.Fatalf("got %+v, want OK=%v", result, tc.want)
			}
		})
	}
}
