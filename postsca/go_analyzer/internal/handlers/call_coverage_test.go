package handlers

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestAuditedPolicyReadersKeepTheirOwnCallAndReceiver(t *testing.T) {
	const module = "github.com/microcosm-cc/bluemonday"
	fixture := filepath.Join("..", "..", "..", "..", "tests", "fixtures", "bluemonday", "minus")
	root := t.TempDir()
	for _, name := range []string{"go.mod", "go.sum"} {
		raw, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	const source = `package main
import ("strings"; b "github.com/microcosm-cc/bluemonday")
func main() {
	limited := b.UGCPolicy()
	_ = limited.Sanitize("one")
	_ = limited.SanitizeReader(strings.NewReader("two"))
	permissive := b.UGCPolicy()
	permissive.AllowElements("select", "style", "option")
	_ = permissive.SanitizeBytes([]byte("three"))
}
`
	write := func(source string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(source)
	ctx := context.Background()
	ref := protocol.ProjectRef{Directory: root, Package: "."}
	session := program.NewSession(ref)
	session.CallCoverage = true
	for _, tc := range []struct{ method, status, variable string }{
		{"Sanitize", "FALSE", "limited"}, {"SanitizeReader", "FALSE", "limited"},
		{"SanitizeBytes", "TRUE", "permissive"},
	} {
		b := protocol.Binding{Module: module, Package: module, Symbol: "(*Policy)." + tc.method}
		req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Kind: "configuration", Binding: b,
			Property: &protocol.PropertyCheck{Feature: protocol.PolicyElements, Operator: "contains_all",
				Subject: &protocol.ValueSelector{Kind: "receiver"}, Literal: []any{"select", "style", "option"}}}}
		resp := (ReceiverInventory{}).Check(ctx, session, req)
		proof := resp.Basis.CallCoverage
		if resp.Status != tc.status || proof == nil || !proof.CallsComplete || !proof.StatesComplete ||
			len(proof.Sites) != 1 || proof.Sites[0].Symbol != b.Symbol || proof.Sites[0].Receiver != tc.variable {
			t.Fatalf("%s: %s %s", b.Symbol, resp.Status, resp.Basis.Reason)
		}
	}
	b := protocol.Binding{Module: module, Package: module, Symbol: "(*Policy).SanitizeReaderToWriter"}
	req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Kind: "operation", State: "executed", Binding: b}}
	absent := (OperationExecuted{}).Check(ctx, session, req)
	if absent.Status != "FALSE" || absent.Basis.CallCoverage == nil || len(absent.Basis.CallCoverage.Sites) != 0 {
		t.Fatalf("fourth reader: %s %s", absent.Status, absent.Basis.Reason)
	}
	write(source + "var outside any\nfunc init(){ outside = b.UGCPolicy() }\n")
	escaped := program.NewSession(ref)
	escaped.CallCoverage = true
	incomplete := (OperationExecuted{}).Check(ctx, escaped, req)
	if incomplete.Status != "UNKNOWN" || incomplete.Basis.CallCoverage != nil {
		t.Fatalf("escaped receiver: %s %s", incomplete.Status, incomplete.Basis.Reason)
	}
}

func TestCallCoverageRequiresClosedExecutableAndAllMethodUses(t *testing.T) {
	for _, tc := range []struct {
		name, selector, source string
		absent                 bool
	}{
		{"unused-method", ".", "func main(){}", true},
		{"initializer-call", ".", "var _ = api.Tag(0).Mark(); func main(){}", false},
		{"dependency-call", ".", "import \"example.org/cover/bridge\"\nfunc main(){bridge.Run()}", false},
		{"captured-method", ".", "var f = api.Tag(0).Mark; func main(){ f() }", false},
		{"interface-dispatch", ".", "func use(v interface{Mark() int}){v.Mark()}; func main(){use(api.Tag(0))}", false},
		{"library-selected-alone", "./api", "func main(){api.Tag(0).Mark()}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"go.mod":           "module example.org/cover\n\ngo 1.26\n",
				"api/api.go":       "package api\ntype Tag int\nfunc (Tag) Mark() int {return 0}\nconst Name = 0\n",
				"bridge/bridge.go": "package bridge\nimport \"example.org/cover/api\"\nfunc Run(){api.Tag(0).Mark()}\n",
				"main.go":          "package main\nimport \"example.org/cover/api\"\n" + tc.source + "\nconst _ = api.Name\n",
			}
			for name, source := range files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ref := protocol.ProjectRef{Directory: root, Package: tc.selector}
			s := program.NewSession(ref)
			s.CallCoverage = true
			req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Kind: "operation", State: "present", Binding: protocol.Binding{
				Module: "example.org/cover", Package: "example.org/cover/api", Symbol: "(Tag).Mark"}}}
			_, all, err := s.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			b := req.Condition.Binding
			target := resolveOperationSymbol(all[b.Package], b)
			got := provenCallAbsence(context.Background(), s, req, all, target)
			if (got != nil) != tc.absent {
				t.Fatalf("unexpected coverage: %+v", got)
			}
			if got != nil && (got.Status != "FALSE" || len(got.Basis.CallCoverage.Scope) != 2 || len(got.Basis.CallCoverage.Sites) != 0) {
				t.Fatalf("incomplete evidence: %+v", got)
			}
			req.Condition.State = "executed"
			execution := (OperationExecuted{}).Check(context.Background(), s, req)
			if tc.absent {
				if execution.Status != "FALSE" || execution.Basis.Code != "typed_call_absent" || execution.Basis.CallCoverage == nil {
					t.Fatalf("execution must be impossible in the selected build: %+v", execution)
				}
			} else if execution.Status != "UNKNOWN" || execution.Basis.Code != "trace_missing" || execution.Basis.CallCoverage != nil {
				t.Fatalf("execution cannot be excluded: %+v", execution)
			}
		})
	}
}

func TestUnlinkedDependencyRequiresARealDeclaration(t *testing.T) {
	root := t.TempDir()
	// Use the helper's own pinned module graph and checksums. Only the
	// declaration lookup sees x/mod; the test executable imports nothing.
	for _, name := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\nfunc main(){}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ref := protocol.ProjectRef{Directory: root, Package: "."}
	session := program.NewSession(ref)
	session.CallCoverage = true
	_, all, err := session.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		symbol string
		known  bool
	}{{"IsValid", true}, {"MisspelledName", false}} {
		b := protocol.Binding{Module: "golang.org/x/mod", Package: "golang.org/x/mod/semver", Symbol: tc.symbol}
		req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Binding: b}}
		result := provenCallAbsence(context.Background(), session, req, all, operationSymbol{})
		if (result != nil) != tc.known {
			t.Fatalf("%s: unexpected call coverage: %+v", tc.symbol, result)
		}
	}

	for _, tc := range []struct {
		name, source, symbol, want string
	}{
		{"unrelated-unsafe", "import \"unsafe\"\nconst _ = unsafe.Sizeof(0)", "IsValid", "FALSE"},
		{"missing-declaration", "", "MisspelledName", "UNKNOWN"},
		{"target-linkname", "import _ \"unsafe\"\n//go:linkname linked golang.org/x/mod/semver.IsValid\nfunc linked(string) bool", "IsValid", "UNKNOWN"},
		{"plugin-import", "import _ \"plugin\"", "IsValid", "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "package main\n" + tc.source + "\nfunc main() {}\n"
			if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			s := program.NewSession(ref)
			s.CallCoverage = true
			for state, handler := range map[string]Handler{"executed": OperationExecuted{}, "reachable": OperationReachable{}} {
				req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Kind: "operation", State: state,
					Binding: protocol.Binding{Module: "golang.org/x/mod", Package: "golang.org/x/mod/semver", Symbol: tc.symbol}}}
				result := handler.Check(context.Background(), s, req)
				if result.Status != tc.want {
					t.Fatalf("%s: wanted %s, got %+v", state, tc.want, result)
				}
				if tc.want == "FALSE" && (result.Basis.Code != "declaring_package_absent" || result.Basis.CallCoverage == nil) {
					t.Fatalf("%s: expected proof the declaring package is outside the build: %+v", state, result)
				}
				if tc.want == "UNKNOWN" && result.Basis.CallCoverage != nil {
					t.Fatalf("%s: unexpected proof of global absence: %+v", state, result)
				}
			}
		})
	}
}

func TestUnlinkedOrdinaryBodyDoesNotRequireOptionalDependencyTypes(t *testing.T) {
	const module = "example.org/application"
	root := t.TempDir()
	files := map[string]string{
		"go.mod":            "module " + module + "\n\ngo 1.26\n",
		"main.go":           "package main\nfunc main(){}\n",
		"optional/api.go":   "package optional\nimport _ \"example.org/unavailable\"\nfunc Run(){}\nvar Alias = Run\nfunc Generic[T any](){}\n",
		"optional/extra.go": "//go:build extra\n\npackage optional\nfunc OnlyWithTag(){}\n",
	}
	for name, contents := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GOPROXY", "off")
	ref := protocol.ProjectRef{Directory: root, Package: "."}
	session := program.NewSession(ref)
	session.CallCoverage = true
	for _, tc := range []struct{ module, symbol, want string }{
		{module, "Run", "FALSE"}, {module, "Alias", "UNKNOWN"}, {module, "Generic", "UNKNOWN"},
		{module, "OnlyWithTag", "UNKNOWN"}, {"example.org/other", "Run", "UNKNOWN"},
	} {
		req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Kind: "operation", State: "executed",
			Binding: protocol.Binding{Module: tc.module, Package: module + "/optional", Symbol: tc.symbol}}}
		resp := (OperationExecuted{}).Check(context.Background(), session, req)
		if resp.Status != tc.want {
			t.Fatalf("%s %s: wanted %s, got %+v", tc.module, tc.symbol, tc.want, resp)
		}
		if resp.Status == "FALSE" && (resp.Basis.Code != "declaring_package_absent" || resp.Basis.CallCoverage == nil ||
			resp.Basis.Evidence[0].Function != module+"/optional.Run" || resp.Basis.Evidence[0].SHA256 == "") {
			t.Fatalf("missing source and graph evidence: %+v", resp)
		}
	}
}

func TestLibraryCallbackMayInvokeUnlinkedDeclaration(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	for file, source := range map[string]string{
		"go.mod":     "module example.org/app\n\ngo 1.26\n",
		"sub/sub.go": "package sub\nfunc Run(f func()) { f() }\n",
		"main.go":    "package main\nimport \"example.org/app/sub\"\nfunc First() {}\nfunc main() { sub.Run(First) }\n",
	} {
		if err := os.WriteFile(filepath.Join(root, file), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ref := protocol.ProjectRef{Directory: root, Package: "./sub"}
	s := program.NewSession(ref)
	s.CallCoverage = true
	req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Kind: "operation", State: "present",
		Binding: protocol.Binding{Module: "example.org/app", Package: "example.org/app", Symbol: "First"}}}
	got := (OperationPresent{}).Check(context.Background(), s, req)
	if got.Status != "UNKNOWN" || got.Basis.Code != "dynamic_call_target" || got.Basis.CallCoverage != nil {
		t.Fatalf("unresolved call in the selected library: %+v", got)
	}
}
