package handlers

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/classmodels"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"example.org/postsca-go-analyzer/internal/testdata/yamlfixture"
)

func parserClassRequest(directory string) (*program.Session, protocol.ConditionRequest) {
	model := classmodels.Descriptor()
	ref := protocol.ProjectRef{Directory: directory, Package: ".", Tags: []string{}}
	s := program.NewSession(ref)
	s.ParserClasses = true
	s.HTTPPaths = true
	s.ClassShapes = true
	req := protocol.ConditionRequest{ProtocolVersion: protocol.Version, RequestID: "parser-class-check", ProjectRef: ref,
		Condition: protocol.Condition{ID: "shape", Kind: "data_property", Binding: protocol.Binding{ID: "operation", ComponentID: "parser", Module: model.Operation.Module, Package: model.Operation.Package, Symbol: model.Operation.Symbol},
			Property: &protocol.PropertyCheck{Feature: model.Feature, Operator: "matches_class", Literal: model.ClassID, Interpretation: "feasible", Subject: &protocol.ValueSelector{Kind: "argument", Index: 0}}}}
	return s, req
}

func checkParserClass(t *testing.T, s *program.Session, req protocol.ConditionRequest, want string) protocol.ConditionResponse {
	t.Helper()
	got := SessionWithParserClasses(false, false, true, true, true).Check(context.Background(), s, req)
	if got.Status != want || got.Basis.Reason == "" {
		t.Fatalf("want %s, got %+v", want, got)
	}
	if proof := got.Basis.ParserClass; proof != nil {
		if err := protocol.ValidateParserClassProof(proof, req.Condition, got.Status, got.Basis.Evidence); err != nil {
			t.Fatalf("invalid generated parser proof: %v\n%+v", err, proof)
		}
		receipt := ParserModelReceipts(context.Background(), s)[proof.ModelID]
		if !reflect.DeepEqual(receipt, proof.Dependency) {
			t.Fatal("condition proof differs from actual snapshot receipt")
		}
		if got.Basis.HTTPPath != nil && got.Basis.HTTPPath.PathID != proof.PathID {
			t.Fatal("parser/HTTP proof paths differ")
		}
	}
	return got
}

func TestParserClassYAMLControlsAndSelectedArgument(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, want string }{{"http", "TRUE"}, {"literal", "FALSE"}, {"file", "UNKNOWN"}, {"fixed", "UNKNOWN"}} {
		t.Run(tc.name, func(t *testing.T) {
			s, req := parserClassRequest(filepath.Join(root, "tests", "fixtures", "yaml", tc.name))
			got := checkParserClass(t, s, req, tc.want)
			if tc.name == "http" || tc.name == "literal" {
				if got.Basis.ParserClass == nil || len(got.Basis.ParserClass.Dependency.Files) != 13 {
					t.Fatal("missing audited parser snapshot")
				}
				operation := req
				operation.Condition.Kind = "operation"
				operation.Condition.Property = nil
				operation.Condition.State = "reachable"
				called := (OperationReachable{}).Check(context.Background(), s, operation)
				if called.Status != "TRUE" || called.Basis.HTTPPath == nil || called.Basis.HTTPPath.PathID != got.Basis.ParserClass.PathID {
					t.Fatalf("reachability and shape do not describe one invocation: %+v", called.Basis)
				}
			}
			if tc.name == "http" {
				if got.Basis.ParserClass.Witness == nil || got.Basis.ParserClass.Witness.ByteLength != 1020153 {
					t.Fatal("missing finite source-backed witness")
				}
				req.Condition.Property.Subject.Index = 1
				other := checkParserClass(t, s, req, "UNKNOWN")
				if other.Basis.ParserClass != nil {
					t.Fatal("argument 1 was treated as input bytes")
				}
			}
			if s.LoadCount() != 1 {
				t.Fatalf("loaded project %d times", s.LoadCount())
			}
		})
	}
}

func TestParserClassUsesParsedDependencySnapshot(t *testing.T) {
	// A local vendor tree provides the real module identity without a replace.
	// Only this temporary copy is changed; shared module caches stay read only.
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	parserDir := filepath.Join(dir, "vendor", "gopkg.in", "yaml.v2")
	if err := os.MkdirAll(parserDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, raw := range yamlfixture.Sources(t, root) {
		if err := os.WriteFile(filepath.Join(parserDir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GOFLAGS", "-mod=vendor")
	for name, source := range map[string]string{
		"go.mod":             "module example.org/parser-snapshot\n\ngo 1.26\n\nrequire gopkg.in/yaml.v2 v2.2.7\n",
		"vendor/modules.txt": "# gopkg.in/yaml.v2 v2.2.7\n## explicit\ngopkg.in/yaml.v2\n",
		"main.go": `package main
import("io";"net/http";"gopkg.in/yaml.v2")
func main(){http.ListenAndServe(":8080",http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
 body,err:=io.ReadAll(r.Body);if err!=nil{return};var value any;yaml.Unmarshal(body,&value)
}))}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, req := parserClassRequest(dir)
	original := checkParserClass(t, s, req, "TRUE")
	file := filepath.Join(parserDir, "readerc.go")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(raw, []byte("\n// changed after parsing\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	same := checkParserClass(t, s, req, "TRUE")
	if !reflect.DeepEqual(original.Basis.ParserClass.Dependency, same.Basis.ParserClass.Dependency) {
		t.Fatal("receipt reread changed on-disk dependency")
	}
	fresh, newReq := parserClassRequest(dir)
	changed := checkParserClass(t, fresh, newReq, "UNKNOWN")
	if !strings.Contains(changed.Basis.Reason, "readerc.go") || changed.Basis.ParserClass != nil {
		t.Fatalf("changed implementation reused the old model: %+v", changed.Basis)
	}
}
