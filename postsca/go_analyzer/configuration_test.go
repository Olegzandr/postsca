package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func blueFixture(t *testing.T, variant string) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "tests", "fixtures", "bluemonday", variant))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
func blueRequest(directory string, elements ...string) Request {
	return Request{Directory: directory, Module: bluePath, Symbol: "(*Policy).Sanitize", ArgumentIndex: 0, Configurations: []ConfigurationRequest{{ID: "elements", Feature: "bluemonday.policy.allowed_elements", Operator: "contains_all", Expected: elements}}}
}
func blueProgram(t *testing.T, source string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"go.mod", "go.sum"} {
		raw, err := os.ReadFile(filepath.Join(blueFixture(t, "plus"), name))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, name), string(raw))
	}
	writeFile(t, filepath.Join(dir, "main.go"), source)
	return dir
}
func TestBlueRealFixturesAndProfileElements(t *testing.T) {
	for _, tc := range []struct{ variant, want string }{{"plus", "TRUE"}, {"minus", "FALSE"}} {
		t.Run(tc.variant, func(t *testing.T) {
			req := blueRequest(blueFixture(t, tc.variant), "select", "option", "style")
			req.Configurations = append(req.Configurations, ConfigurationRequest{ID: "renamed-baseline", Feature: "bluemonday.policy.allowed_elements", Operator: "contains_all", Expected: []string{"a", "table", "p"}}, ConfigurationRequest{ID: "different-list", Feature: "bluemonday.policy.allowed_elements", Operator: "contains_all", Expected: []string{"select", "option", "style", "postsca-never-allowed"}}, ConfigurationRequest{ID: "unsupported", Feature: "other.feature", Operator: "contains_all", Expected: []string{"p"}})
			report := analyze(req)
			candidate := oneCandidate(t, report)
			for name, want := range map[string]string{"elements": tc.want, "renamed-baseline": "TRUE", "different-list": "FALSE", "unsupported": "UNKNOWN"} {
				if got := candidate.ConfigurationFacts[name]; got.Status != want {
					t.Fatalf("%s=%+v; want %s", name, got, want)
				}
			}
			for _, value := range []Fact{candidate.Operation, candidate.Control, candidate.Shape, candidate.Joint} {
				if value.Status != "UNKNOWN" {
					t.Fatalf("configuration facts must not imply remaining scenario facts: %+v", value)
				}
			}
			object := candidate.Bindings["object"].(map[string]any)
			if object["origin"] == nil || object["status"] != "TRUE" {
				t.Fatalf("missing concrete receiver origin: %+v", object)
			}
			if report.SearchComplete || report.StatesComplete {
				t.Fatal("configuration collector must not claim complete analysis")
			}
		})
	}
}
func TestBlueTwoReceiversRemainSeparate(t *testing.T) {
	dir := blueProgram(t, `package main
import b "github.com/microcosm-cc/bluemonday"
func main(){
 p:=b.UGCPolicy()
 q:=b.UGCPolicy()
 q.AllowElements("select","option","style")
 _=p.Sanitize("")
 _=q.Sanitize("")
}`)
	report := analyze(blueRequest(dir, "select", "option", "style"))
	if report.RunStatus != "OK" || len(report.Candidates) != 2 {
		t.Fatalf("expected two candidates: %+v", report)
	}
	objects := map[string]string{}
	statuses := map[string]string{}
	for _, candidate := range report.Candidates {
		object := candidate.Bindings["object"].(map[string]any)
		name := object["name"].(string)
		objects[name] = object["id"].(string)
		statuses[name] = candidate.ConfigurationFacts["elements"].Status
	}
	if objects["p"] == objects["q"] || statuses["p"] != "FALSE" || statuses["q"] != "TRUE" {
		t.Fatalf("receiver identities or configurations mixed: %+v %+v", objects, statuses)
	}
}
func TestBlueUnsupportedConstructionIsUnknown(t *testing.T) {
	for _, tc := range []struct{ name, body, extra string }{
		{"branch", `p:=b.UGCPolicy();if true {p.AllowElements("select")};_=p.Sanitize("")`, ""},
		{"reassignment", `p:=b.UGCPolicy();p=b.UGCPolicy();_=p.Sanitize("")`, ""},
		{"alias", `p:=b.UGCPolicy();q:=p;_=q;_=p.Sanitize("")`, ""},
		{"escape", `p:=b.UGCPolicy();inspect(p);_=p.Sanitize("")`, `func inspect(*b.Policy){}`},
		{"method_value", `p:=b.UGCPolicy();f:=p.AllowElements;_=f;_=p.Sanitize("")`, ""},
		{"dynamic_argument", `p:=b.UGCPolicy();p.AllowElements(name());_=p.Sanitize("")`, `func name() string{return "select"}`},
		{"spread", `p:=b.UGCPolicy();p.AllowElements([]string{"select"}...);_=p.Sanitize("")`, ""},
		{"late_mutation", `p:=b.UGCPolicy();_=p.Sanitize("");p.AllowElements("select")`, ""},
		{"closure_before_mutation", `p:=b.UGCPolicy();f:=func(){_=p.Sanitize("")};p.AllowElements("select");f()`, ""},
		{"nested_closure", `p:=b.UGCPolicy();func(){func(){_=p.Sanitize("")}()}()`, ""},
		{"other_mutator", `p:=b.UGCPolicy();p.AllowComments();_=p.Sanitize("")`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := blueProgram(t, "package main\nimport b \"github.com/microcosm-cc/bluemonday\"\nfunc main(){"+tc.body+"}\n"+tc.extra)
			candidate := oneCandidate(t, analyze(blueRequest(dir, "select")))
			value := candidate.ConfigurationFacts["elements"]
			if value.Status != "UNKNOWN" || value.Reason == "" {
				t.Fatalf("unsupported construction should be explained UNKNOWN: %+v", value)
			}
		})
	}
}
func TestBlueConstantAdditionsAndOrdering(t *testing.T) {
	dir := blueProgram(t, `package main
import b "github.com/microcosm-cc/bluemonday"
func main(){
 const element="SELECT"
 p:=b.UGCPolicy()
 p.AllowElements(element)
 p.AllowElements("option","style")
 f:=func(){_=p.Sanitize("")}
 f()
}`)
	report := analyze(blueRequest(dir, "select", "option", "style"))
	candidate := oneCandidate(t, report)
	if candidate.ConfigurationFacts["elements"].Status != "TRUE" {
		t.Fatalf("constant additions before closure should union with normalized library names: %+v", candidate.ConfigurationFacts)
	}
	request := blueRequest(dir, "select")
	request.ArgumentIndex = 1
	if got := oneCandidate(t, analyze(request)).ConfigurationFacts["elements"]; got.Status != "UNKNOWN" {
		t.Fatalf("method receiver must not shift explicit argument indexes: %+v", got)
	}
}
func TestBlueObjectIdentitySurvivesRelocation(t *testing.T) {
	source := `package main
import b "github.com/microcosm-cc/bluemonday"
func main(){p:=b.UGCPolicy();_=p.Sanitize("")}`
	a := oneCandidate(t, analyze(blueRequest(blueProgram(t, source), "p")))
	b := oneCandidate(t, analyze(blueRequest(blueProgram(t, source), "p")))
	if a.ID != b.ID || a.Bindings["object"].(map[string]any)["id"] != b.Bindings["object"].(map[string]any)["id"] {
		t.Fatal("opaque IDs must not depend on extraction directory")
	}
	if !strings.HasPrefix(a.Bindings["object"].(map[string]any)["id"].(string), "object:") {
		t.Fatal("object identity missing")
	}
}
