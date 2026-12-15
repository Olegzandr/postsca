package handlers

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestExecutedMethodNeedsSourceAndLinkAbsence(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "amd64")
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", "-mod=readonly")
	for _, tc := range []struct {
		name, use string
		absent    bool
	}{
		{"absent", "func main() { _ = api.Item{} }", true},
		{"inlineable", "func main() { new(api.Item).Observe() }", false},
		{"method-value", "var f = (*api.Item).Observe; func main() {}", false},
		{"interface", "func invoke(x interface{ Observe() }) { x.Observe() }; func main() { invoke(new(api.Item)) }", false},
		{"reflection", "func main() { reflect.ValueOf(new(api.Item)).MethodByName(\"Observe\").Call(nil) }", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "api"), 0700); err != nil {
				t.Fatal(err)
			}
			imports := "import \"example.org/sample/api\"\n"
			if tc.name == "reflection" {
				imports += "import \"reflect\"\n"
			}
			for path, content := range map[string]string{
				"go.mod":     "module example.org/sample\n\ngo 1.26\n",
				"main.go":    "package main\n" + imports + tc.use,
				"api/api.go": "package api\ntype Item struct{}; func (*Item) Observe() {}\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ref := protocol.ProjectRef{Directory: dir, Package: "."}
			s := program.NewSession(ref)
			s.CallCoverage = true
			b := protocol.Binding{Module: "example.org/sample", Package: "example.org/sample/api", Symbol: "(*Item).Observe"}
			req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Binding: b, Kind: "operation", State: "executed"}}
			got := (OperationExecuted{}).Check(context.Background(), s, req)
			if tc.absent {
				if got.Status != "FALSE" || got.Basis.CallCoverage == nil || got.Basis.Code != "typed_call_absent" {
					t.Fatalf("missing build-wide absence proof: %s %s", got.Status, got.Basis.Code)
				}
			} else if got.Status != "UNKNOWN" {
				t.Fatalf("expected UNKNOWN for possible execution, got %s", got.Status)
			}
			req.Condition.State = "reachable"
			_, all, err := s.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			method := resolveOperationSymbol(all[b.Package], b)
			proof := unreferencedLinkedFunction(context.Background(), s, req, all, method.fn)
			if (proof != nil) != tc.absent {
				t.Fatalf("reachable method received an incorrect linked-absence proof: %v", proof)
			}
		})
	}
}

func TestLinkedFunctionAbsenceNeedsBothTypedAndLinkEvidence(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "amd64")
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", "-mod=readonly")
	for _, tc := range []struct {
		name, extra, mutation string
		closed                bool
	}{
		{"no-reference", "", "", true},
		{"unused-function-value", "var _ = api.Target", "", false},
		{"inlineable-call", "func unused(){ api.Target() }", "", false},
		{"native-input-changed", "", "fixture.s", false},
		{"go-input-added", "", "extra.go", false},
		{"go-input-removed", "", "remove", false},
		{"linkname", "//go:linkname alias example.org/sample/api.Target\nfunc alias()", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(file, contents string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, file), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(dir, "api"), 0700); err != nil {
				t.Fatal(err)
			}
			write("go.mod", "module example.org/sample\n\ngo 1.26\n")
			write("api/api.go", "package api\nfunc Other() {}\nfunc Target() {}\n")
			write("main.go", "package main\nimport (\"example.org/sample/api\"; _ \"unsafe\")\n"+tc.extra+"\nfunc main(){ api.Other() }\n")
			write("fixture.s", "// selected native input\n")
			write("initial.go", "package main\n")
			ref := protocol.ProjectRef{Directory: dir, Package: "."}
			session := program.NewSession(ref)
			session.CallCoverage = true
			ctx := context.Background()
			_, all, err := session.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.mutation {
			case "fixture.s":
				write("fixture.s", "// modified\n")
			case "extra.go":
				write("extra.go", "package main\n")
			case "remove":
				if err := os.Remove(filepath.Join(dir, "initial.go")); err != nil {
					t.Fatal(err)
				}
			}
			b := protocol.Binding{Module: "example.org/sample", Package: "example.org/sample/api", Symbol: "Target"}
			req := protocol.ConditionRequest{ProjectRef: ref, Condition: protocol.Condition{Binding: b, Kind: "operation", State: "reachable"}}
			fn := resolveOperationSymbol(all[b.Package], b).fn
			found := unreferencedLinkedFunction(ctx, session, req, all, fn)
			if tc.closed != (found != nil && found.Status == "FALSE" && found.Basis.CallCoverage != nil) {
				t.Fatalf("unexpected proof: %+v", found)
			}
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if tc.closed && unreferencedLinkedFunction(cancelled, session, req, all, fn) != nil {
				t.Fatal("cancelled proof accepted")
			}
		})
	}
}
