package handlers

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func shapeTestSession(t *testing.T, source, symbol string) (*program.Session, protocol.ConditionRequest, string) {
	t.Helper()
	s, req, file := httpTestSession(t, source)
	s.ClassShapes = true
	req.Condition.Binding.Symbol = symbol
	req.Condition.Kind = "data_property"
	req.Condition.Control = nil
	req.Condition.Property = &protocol.PropertyCheck{Feature: "value.string", Operator: "matches_class", Interpretation: "feasible",
		Subject: &protocol.ValueSelector{Kind: "argument", Index: 0}, Literal: "json.array_of_strings"}
	return s, req, file
}

func checkShape(t *testing.T, s *program.Session, req protocol.ConditionRequest, want string) protocol.ConditionResponse {
	t.Helper()
	got := SessionWithShapes(false, false, true, true).Check(context.Background(), s, req)
	if got.Status != want || got.Basis.Reason == "" {
		t.Fatalf("expected %s, got %+v", want, got)
	}
	if proof := got.Basis.ClassProperty; proof != nil {
		if err := protocol.ValidateClassPropertyProof(proof, req.Condition.Property, got.Status, got.Basis.Evidence); err != nil {
			t.Fatalf("collector generated an invalid class proof: %v; %+v", err, proof)
		}
		if got.Basis.HTTPPath != nil && got.Basis.HTTPPath.PathID != proof.PathID {
			t.Fatal("property and HTTP argument belong to different paths")
		}
	}
	return got
}

const shapeLocalAPI = `package main
func Label(first,second string){}
type Pad struct{}
func(Pad)Stamp(first,second string){}
func invoke(fn func(string,string),first,second string){fn(first,second)}
`

func TestClassPropertyLocalMainAndSelectedArgument(t *testing.T) {
	source := shapeLocalAPI + `func main(){invoke(Label,"[]","not-json");invoke(Pad{}.Stamp,"[]","not-json")}`
	for _, symbol := range []string{"Label", "(Pad).Stamp"} {
		t.Run(symbol, func(t *testing.T) {
			s, req, _ := shapeTestSession(t, source, symbol)
			for _, interpretation := range []string{"actual", "feasible"} {
				req.Condition.Property.Interpretation = interpretation
				req.Condition.Property.Subject.Index = 0
				member := checkShape(t, s, req, "TRUE")
				if member.Basis.ClassProperty == nil || member.Basis.ClassProperty.Scope != "local_main" || member.Basis.HTTPPath != nil {
					t.Fatalf("local fact was promoted to an HTTP model: %+v", member.Basis)
				}
				req.Condition.Property.Subject.Index = 1
				other := checkShape(t, s, req, "FALSE")
				if other.Basis.ClassProperty.PathID != member.Basis.ClassProperty.PathID {
					t.Fatal("profile argument switch changed the invocation context")
				}
			}
		})
	}
}

func TestClassPropertyUnestablishedLocalValues(t *testing.T) {
	for _, tc := range []struct{ name, source string }{
		{"dead-caller", shapeLocalAPI + `func dead(){Label("[]", "x")};func main(){}`},
		{"invalid-utf8", shapeLocalAPI + `func main(){Label("[\"\xff\"]", "x")}`},
		{"unknown-parameter", strings.Replace(shapeLocalAPI, "package main", `package main;import "os"`, 1) + `func main(){Label(os.Getenv("LABEL"),"x")}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := shapeTestSession(t, tc.source, "Label")
			for _, interpretation := range []string{"actual", "feasible"} {
				req.Condition.Property.Interpretation = interpretation
				got := checkShape(t, s, req, "UNKNOWN")
				if tc.name == "dead-caller" && got.Basis.ClassProperty != nil {
					t.Fatal("a declaration was converted into an executed argument")
				}
			}
		})
	}
}

func TestClassPropertyHTTPDomainsAndRestrictions(t *testing.T) {
	for _, api := range []struct{ symbol, function string }{{"Label", "Label"}, {"(Pad).Stamp", "Pad{}.Stamp"}} {
		for _, tc := range []struct{ name, prefix, expression, want string }{
			{"unrestricted", "", "string(body)", "TRUE"},
			{"literal-member", "", `"[]"`, "TRUE"},
			{"literal-other", "", `"no"`, "FALSE"},
			{"guard-sufficient", `if len(body)>8{return};`, "string(body)", "TRUE"},
			{"guard-impossible", `if len(body)>1{return};`, "string(body)", "FALSE"},
			{"guard-minimum", `if len(body)<8{return};`, "string(body)", "TRUE"},
			{"guard-wrapper-operand", `if len(pass(string(body)))>8{return};`, "string(body)", "UNKNOWN"},
			{"guard-incompatible", `if len(body)>1{return};if len(body)<2{return};`, "string(body)", "UNKNOWN"},
			{"known-suffix", "", `string(body)+"!"`, "FALSE"},
			{"unknown-transform", "", `strings.TrimSpace(string(body))`, "UNKNOWN"},
		} {
			t.Run(api.symbol+"/"+tc.name, func(t *testing.T) {
				imports := `import("io";"net/http")`
				if tc.name == "unknown-transform" {
					imports = `import("io";"net/http";"strings")`
				}
				source := strings.Replace(shapeLocalAPI, "package main", "package main\n"+imports, 1) + `
func pass(s string)(out string){out=s;return}
func handler(fn func(string,string))http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
 body,err:=io.ReadAll(r.Body);if err!=nil{return};_ = body;` + tc.prefix + `invoke(fn,pass(` + tc.expression + `),"independent")
})}
func main(){mux:=http.NewServeMux();mux.Handle("/",handler(` + api.function + `));http.ListenAndServe(":8080",mux)}`
				s, req, _ := shapeTestSession(t, source, api.symbol)
				got := checkShape(t, s, req, tc.want)
				if got.Basis.ClassProperty != nil && got.Basis.ClassProperty.Scope != "admitted_request" {
					t.Fatal("HTTP property lost its request scope")
				}
				if tc.name == "unrestricted" {
					req.Condition.Property.Interpretation = "actual"
					checkShape(t, s, req, "UNKNOWN")
				}
				if tc.name == "guard-sufficient" || tc.name == "guard-impossible" {
					req.Condition.Kind = "data_control"
					req.Condition.Property = nil
					req.Condition.Control = &protocol.FiniteControl{Index: 0, Extent: "choose", Actor: "actor.untrusted", SourceModel: "http_request_body"}
					control := (HTTPArgumentControl{}).Check(context.Background(), s, req)
					if control.Status != "UNKNOWN" || !strings.Contains(control.Basis.Reason, "restrict") || control.Basis.HTTPPath != nil {
						t.Fatalf("restricted body promoted to arbitrary choice: %+v", control)
					}
				}
			})
		}
	}
}

func TestClassPropertyNoServiceAndSnapshot(t *testing.T) {
	source := strings.Replace(shapeLocalAPI, "package main", `package main;import "net/http"`, 1) + `
func main(){mux:=http.NewServeMux();mux.HandleFunc("/",func(http.ResponseWriter,*http.Request){Label("[]","x")})}`
	s, req, _ := shapeTestSession(t, source, "Label")
	checkShape(t, s, req, "UNKNOWN")
	source = shapeLocalAPI + "//line fake-input.go:900\nfunc main(){Label(\"[]\",\"x\")}\n"
	s, req, file := shapeTestSession(t, source, "Label")
	if _, _, err := s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(source, `"[]"`, `"null"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	got := checkShape(t, s, req, "TRUE")
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(source)))
	for _, point := range got.Basis.Evidence {
		if point.File != file || point.SHA256 != digest || point.Line >= 900 {
			t.Fatalf("not the parsed physical snapshot: %+v", point)
		}
	}
}
