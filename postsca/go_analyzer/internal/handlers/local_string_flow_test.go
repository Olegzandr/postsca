package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestLocalStringFlow(t *testing.T) {
	for _, tc := range []struct{ name, source, body, argShape string }{
		{"copy", `return "local"`, `a:=Source(); copy:=a; Target(pass(copy), "b")`, "identity"},
		{"suffix", `return "local"`, `a:=Source(); Target(pass(a+"!"), "")`, "appended_suffix"},
		{"neighbor", `return "x"`, `a:=Source(); Target("x", a)`, "independent_literal"},
		{"dynamic", `return "x"`, `f:=pass; a:=Source(); Target(f(a), a)`, "unknown"},
		{"ambiguous", `return "x"`, `a:=Source(); Target(a,a); Target(a,"")`, "unknown"},
		{"source-result-on-normal-return", `return pass("x")`, `a:=Source(); Target(a,a)`, "identity"},
		{"nonreturning-source", `for {}`, `a:=Source(); Target(a,a)`, "identity"},
		{"target-inside-source-and-main", `Target("extra",""); return "x"`, `a:=Source(); Target(a,a)`, "unknown"},
		{"unproven-branch", `return "x"`, `a:=Source(); if a!="" {Target(a,a)}`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "package main\nfunc Source()string {" + tc.source + "}\nfunc Target(a,b string){}\nfunc pass(s string)string{x:=s;return x}\nfunc main(){" + tc.body + "}\n"
			for name, data := range map[string]string{"main.go": source, "go.mod": "module local.test/flow\n\ngo 1.26\n"} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0644); err != nil {
					t.Fatal(err)
				}
			}
			session := program.NewSession(protocol.ProjectRef{Directory: root, Package: ".", Tags: []string{}})
			from := protocol.Binding{Module: "local.test/flow", Package: "local.test/flow", Symbol: "Source"}
			to := from
			to.Symbol = "Target"
			got := AnalyzeLocalString(context.Background(), session, from, to, 0)
			if got.Shape != tc.argShape || got.Shape == "unknown" && got.Reason == "" {
				t.Fatalf("%+v", got)
			}
			if got.Shape != "unknown" && (len(got.Evidence) < 3 || !strings.Contains(got.Evidence[0].Detail, "argument[0]")) {
				t.Fatal(got)
			}
			if tc.name == "nonreturning-source" {
				req := protocol.ConditionRequest{Condition: protocol.Condition{Kind: "data_flow", Binding: to,
					StringFlow: &protocol.StringFlow{Source: from, Index: 0, Relation: "derived_from"}}}
				response := (LocalStringFlow{}).Check(context.Background(), session, req)
				if response.Status != "TRUE" || !strings.Contains(response.Basis.Reason, "On normal return") {
					t.Fatalf("missing scope of the static data-flow result: %+v", response)
				}
			}
		})
	}
}

func TestNamedStringResult(t *testing.T) {
	for _, tc := range []struct{ name, definition, shape string }{
		{"assigned", "out = v; return", "identity"},
		{"overwritten", "out = v; out = \"fixed\"; return", "independent_literal"},
		{"zero-value", "return", "independent_literal"},
		{"explicit-zero-value", "return out", "independent_literal"},
		{"unsupported", "defer func(){out=v}(); return", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			body := "package main\nfunc Source() string {return \"x\"}\nfunc Target(v string) {}\n" +
				"func pass(v string)(out string){" + tc.definition + "}\nfunc main(){x := Source(); Target(pass(x))}\n"
			if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module local.test/return\n\ngo 1.26\n"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			session := program.NewSession(protocol.ProjectRef{Directory: root, Package: "."})
			source := protocol.Binding{Module: "local.test/return", Package: "local.test/return", Symbol: "Source"}
			target := source
			target.Symbol = "Target"
			got := AnalyzeLocalString(context.Background(), session, source, target, 0)
			if got.Shape != tc.shape || got.Shape == "unknown" && got.Reason == "" {
				t.Fatalf("%+v", got)
			}
		})
	}
}
