package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func requestFor(directory string) Request {
	return Request{Directory: directory, Package: ".", Tags: []string{}, Module: "gopkg.in/yaml.v2", Symbol: "Unmarshal", ArgumentIndex: 0}
}
func fixtureDir(t *testing.T, variant string) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "tests", "fixtures", "yaml", variant))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
}
func modifiedHTTP(t *testing.T, change func(string) string) string {
	t.Helper()
	dir := t.TempDir()
	source := fixtureDir(t, "http")
	for _, name := range []string{"go.mod", "go.sum", "main.go"} {
		raw, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if name == "main.go" {
			text = change(text)
		}
		writeFile(t, filepath.Join(dir, name), text)
	}
	return dir
}
func oneCandidate(t *testing.T, report Report) Candidate {
	t.Helper()
	if report.RunStatus != "OK" || len(report.Candidates) != 1 {
		t.Fatalf("expected one candidate in completed analysis, got %+v", report)
	}
	c := report.Candidates[0]
	for _, key := range []string{"call", "argument", "context", "actor"} {
		if _, ok := c.Bindings[key].(map[string]any); !ok {
			t.Fatalf("binding %s missing or wrong shape: %+v", key, c.Bindings)
		}
	}
	return c
}
func TestRealControlFixtures(t *testing.T) {
	for _, tc := range []struct{ variant, control, shape, joint string }{{"http", "TRUE", "TRUE", "TRUE"}, {"literal", "FALSE", "FALSE", "UNKNOWN"}, {"file", "UNKNOWN", "UNKNOWN", "UNKNOWN"}} {
		t.Run(tc.variant, func(t *testing.T) {
			r := analyze(requestFor(fixtureDir(t, tc.variant)))
			c := oneCandidate(t, r)
			if c.Operation.Status != "TRUE" || c.Control.Status != tc.control || c.Shape.Status != tc.shape || c.Joint.Status != tc.joint {
				t.Fatalf("unexpected facts %+v", c)
			}
			if r.SearchComplete || r.StatesComplete {
				t.Fatal("bounded candidate analysis must not claim complete project search")
			}
			actual := c.Bindings["call"].(map[string]any)["location"].(Evidence)
			if !strings.Contains(actual.Function, "yamlToJSON") || actual.SHA256 == "" {
				t.Fatalf("actual inner invocation not linked to source: %+v", actual)
			}
			if tc.variant == "http" {
				if c.Joint.ContextID == "" || len(c.Joint.Evidence) < 5 || c.Joint.Proof["source_sha256"] == nil {
					t.Fatalf("joint proof incomplete: %+v", c.Joint)
				}
				if c.Bindings["actor"].(map[string]any)["status"] != "TRUE" {
					t.Fatal("registered HTTP context did not ground actor")
				}
			}
		})
	}
}
func TestInventoryDoesNotRequireScenarioParameters(t *testing.T) {
	r := analyze(Request{Directory: fixtureDir(t, "http"), Inventory: true})
	if r.RunStatus != "OK" || len(r.Diagnostics) != 0 || len(r.Candidates) != 0 {
		t.Fatalf("inventory should load modules without analyzing scenarios: %+v", r)
	}
	selected := map[string]string{}
	for _, m := range r.Modules {
		selected[m.Path] = m.Version
		if m.Dir == "" || m.GoMod == "" {
			t.Fatalf("incomplete selected module metadata: %+v", m)
		}
	}
	if selected["gopkg.in/yaml.v2"] != "v2.2.7" || selected[wrapperPath] != "v1.1.0" {
		t.Fatalf("inventory did not include selected transitive parser: %+v", r.Modules)
	}
}
func TestLineDirectiveKeepsPhysicalEvidenceCoordinates(t *testing.T) {
	const targetCall = "result, err := yaml.YAMLToJSON(raw)"
	var physicalLine int
	dir := modifiedHTTP(t, func(source string) string {
		source = strings.Replace(source, "\t\traw, err := io.ReadAll(r.Body)", "//line missing-generated-input.go:500\n\t\traw, err := io.ReadAll(r.Body)", 1)
		callOffset := strings.Index(source, targetCall)
		if callOffset < 0 {
			t.Fatal("fixture target call not found")
		}
		physicalLine = strings.Count(source[:callOffset], "\n") + 1
		return source
	})
	report := analyze(requestFor(dir))
	candidate := oneCandidate(t, report)
	for _, value := range []Fact{candidate.Operation, candidate.Control, candidate.Shape, candidate.Joint} {
		if value.Status != "TRUE" {
			t.Fatalf("line directive changed the supported proof: %+v", value)
		}
	}
	application := candidate.Bindings["call"].(map[string]any)["application_call"].(Evidence)
	if application.File != filepath.Join(dir, "main.go") || application.Line != physicalLine {
		t.Fatalf("application call must use physical main.go coordinates; want line %d, got %+v", physicalLine, application)
	}
	// Inspect the serialized protocol, including facts, bindings and nested proofs.
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	checked := 0
	var verify func(any)
	verify = func(value any) {
		switch value := value.(type) {
		case map[string]any:
			if file, ok := value["file"].(string); ok {
				checked++
				if strings.Contains(file, "missing-generated-input.go") {
					t.Errorf("logical filename leaked into evidence: %s", file)
				}
				content, err := os.ReadFile(file)
				if err != nil {
					t.Errorf("evidence file is unreadable: %v", err)
				} else {
					digest := sha256.Sum256(content)
					if value["sha256"] != hex.EncodeToString(digest[:]) {
						t.Errorf("evidence hash does not match physical file %s", file)
					}
					line, lineOK := value["line"].(float64)
					column, columnOK := value["column"].(float64)
					if !lineOK || line < 1 || line > float64(strings.Count(string(content), "\n")+1) || !columnOK || column < 1 {
						t.Errorf("invalid physical coordinates: %+v", value)
					}
				}
			}
			for _, child := range value {
				verify(child)
			}
		case []any:
			for _, child := range value {
				verify(child)
			}
		}
	}
	verify(document)
	if checked == 0 {
		t.Fatal("no evidence was checked")
	}
}
func TestUnsupportedPathsCannotProveHTTPFeasibility(t *testing.T) {
	before := func(s, extra string) string {
		return strings.Replace(s, "result, err := yaml.YAMLToJSON(raw)", extra+"\n\t\tresult, err := yaml.YAMLToJSON(raw)", 1)
	}
	cases := []struct {
		name   string
		change func(string) string
	}{
		{"size_guard", func(s string) string { return before(s, "if len(raw) > 100 { return }") }},
		{"double_body_read", func(s string) string {
			return strings.Replace(s, "raw, err := io.ReadAll(r.Body)", "_, _ = io.ReadAll(r.Body)\n\t\traw, err := io.ReadAll(r.Body)", 1)
		}},
		{"byte_mutation", func(s string) string { return before(s, "raw[0] = 'x'") }},
		{"nil_dereference", func(s string) string { return before(s, "var missing *int\n\t\t_ = *missing") }},
		{"input_loop", func(s string) string { return before(s, "for len(raw) > 100 { raw = raw[1:] }") }},
		{"invalid_port", func(s string) string { return strings.Replace(s, "127.0.0.1:8080", "127.0.0.1:-1", 1) }},
		{"nonlocal_ip", func(s string) string { return strings.Replace(s, "127.0.0.1:8080", "203.0.113.9:8080", 1) }},
		{"bad_host", func(s string) string { return strings.Replace(s, "127.0.0.1:8080", "invalid.example:8080", 1) }},
		{"unregistered_handler", func(s string) string {
			return strings.Replace(s, `log.Fatal(http.ListenAndServe("127.0.0.1:8080", newHandler()))`, `log.Print(newHandler())`, 1)
		}},
		{"failed_io_branch", func(s string) string { return strings.Replace(s, "if err != nil {", "if err == nil {", 1) }},
		{"panic_init_without_calls", func(s string) string {
			return strings.Replace(s, "func newHandler()", "var zero int\nvar impossible = 1 / zero\n\nfunc newHandler()", 1)
		}},
		{"nil_init_without_calls", func(s string) string {
			return strings.Replace(s, "func newHandler()", "var missing *int\nvar impossible = *missing\n\nfunc newHandler()", 1)
		}},
		{"unrelated_invalid_file_read", func(s string) string {
			s = strings.Replace(s, `"log"`, `"log"`+"\n\t\"os\"", 1)
			return before(s, `if _, err := os.ReadFile("\x00"); err != nil { return }`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := oneCandidate(t, analyze(requestFor(modifiedHTTP(t, tc.change))))
			if c.Operation.Status == "TRUE" || c.Control.Status == "TRUE" || c.Shape.Status == "TRUE" || c.Joint.Status == "TRUE" {
				t.Fatalf("unsupported prefix yielded a positive fact: %+v", c)
			}
		})
	}
}
func TestWrongRequestedTargetOrArgumentRemainsUnknown(t *testing.T) {
	for _, tc := range []struct {
		symbol string
		index  int
	}{{"Unmarshal", 1}, {"Unmarshal", 9}, {"UnmarshalStrict", 0}} {
		t.Run(tc.symbol+string(rune('0'+tc.index)), func(t *testing.T) {
			req := requestFor(fixtureDir(t, "http"))
			req.Symbol = tc.symbol
			req.ArgumentIndex = tc.index
			c := oneCandidate(t, analyze(req))
			if c.Operation.Status != "UNKNOWN" || c.Control.Status != "UNKNOWN" || c.Shape.Status != "UNKNOWN" || c.Joint.Status != "UNKNOWN" {
				t.Fatalf("unproven requested target/argument became known: %+v", c)
			}
		})
	}
}
func TestUnknownThirdPartyInitializationPreventsEntryProof(t *testing.T) {
	dir := modifiedHTTP(t, func(s string) string {
		return strings.Replace(s, `"log"`, `"log"`+"\n\t_ \"example.org/sideeffect\"", 1)
	})
	gomod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "go.mod"), string(gomod)+"\nrequire example.org/sideeffect v0.0.0\nreplace example.org/sideeffect => ./sideeffect\n")
	writeFile(t, filepath.Join(dir, "sideeffect", "go.mod"), "module example.org/sideeffect\n\ngo 1.26.0\n")
	writeFile(t, filepath.Join(dir, "sideeffect", "init.go"), "package sideeffect\nfunc init(){ panic(\"no main\") }\n")
	c := oneCandidate(t, analyze(requestFor(dir)))
	if c.Operation.Status != "UNKNOWN" || c.Joint.Status != "UNKNOWN" {
		t.Fatalf("third-party initialization was ignored: %+v", c)
	}
}
func TestLoadFailureIsTechnicalError(t *testing.T) {
	r := analyze(requestFor(filepath.Join(t.TempDir(), "absent")))
	if r.RunStatus != "ERROR" || len(r.Diagnostics) == 0 || len(r.Candidates) != 0 {
		t.Fatalf("expected load error: %+v", r)
	}
}
func TestPlainMappingDoesNotClassifyFlowCollectionsAsSafe(t *testing.T) {
	if !plainMapping("key: value\n") {
		t.Fatal("control literal must be recognized")
	}
	for _, text := range []string{"[[[[]]]]", "key: [value]", "key: {nested: value}", "key: &anchor value\nother: *anchor", "key: |\n  body", ""} {
		if plainMapping(text) {
			t.Fatalf("non-plain mapping classified as safe: %q", text)
		}
	}
}
