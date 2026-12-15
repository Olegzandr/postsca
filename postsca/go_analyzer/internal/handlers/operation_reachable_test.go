package handlers

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestReachableFromMain(t *testing.T) {
	for _, tc := range []struct{ name, entry, first, second, code string }{
		{"unused-wrapper", "", "FALSE", "FALSE", "unreachable_from_main"},
		{"connected", "unused()", "TRUE", "TRUE", "reachable_call_chain"},
		{"unresolved-callback", "invoke(unused)", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"interface-dispatch", "dispatch(&api.Device{})", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"dead-branch", "if false { unused() }", "FALSE", "FALSE", "unreachable_from_main"},
		{"unknown-guard", "if flag() { unused() }", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"after-return", "return; unused()", "FALSE", "FALSE", "unreachable_from_main"},
		{"opaque-prefix", "panic(\"stop\"); unused()", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"new-value", "_ = new(run())", "TRUE", "TRUE", "reachable_call_chain"},
		{"new-guard", "if run() { }", "TRUE", "TRUE", "reachable_call_chain"},
		{"new-panic", "_ = new(fail()); unused()", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"convert-without-invoking", "type callback func(); _ = callback(unused)", "FALSE", "FALSE", "unreachable_from_main"},
		{"convert-opaque-operand", "type callback func(); _ = callback(opaqueCallback())", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"convert-pointer", "type Other api.Device; var p *api.Device; _ = (*Other)(p); unused()", "TRUE", "TRUE", "reachable_call_chain"},
		{"convert-opaque-pointer", "type Other api.Device; _ = (*Other)(opaquePointer()); unused()", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"convert-slice-pointer", "var data []int; _ = (*[1]int)(data); unused()", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"empty-range", "for range 0 { unused() }", "FALSE", "FALSE", "unreachable_from_main"},
		{"nonempty-range", "for range 3 { unused() }", "TRUE", "TRUE", "reachable_call_chain"},
		{"range-return", "for range \"ok\" { return }; unused()", "FALSE", "FALSE", "unreachable_from_main"},
		{"range-break", "for range 2 { if true { break }; unused() }; unused()", "TRUE", "TRUE", "reachable_call_chain"},
		{"range-continue", "for range 2 { continue; unused() }", "FALSE", "FALSE", "unreachable_from_main"},
		{"inner-range-break", "for range 2 { for range 3 { break }; return }; unused()", "FALSE", "FALSE", "unreachable_from_main"},
		{"after-empty-slice", "for range []int{} { return }; unused()", "TRUE", "TRUE", "reachable_call_chain"},
		{"after-nonempty-slice", "for _, n := range []int{2:7} { _ = n }; unused()", "TRUE", "TRUE", "reachable_call_chain"},
		{"range-skips-array-operand", "var p *[2]int; for range *p { unused() }", "TRUE", "TRUE", "reachable_call_chain"},
		{"range-evaluates-array-call", "for range [1]bool{run()} {}", "TRUE", "TRUE", "reachable_call_chain"},
		{"range-opaque-operand", "for range [1]bool{fail()} { unused() }", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"range-unproven-dereference", "var p *[2]int; for _, v := range p { _ = v; unused() }", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"unknown-range", "var data []int; for range data { unused() }", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
		{"after-finite-empty-body", "var data []int; for range data {}; unused()", "TRUE", "TRUE", "reachable_call_chain"},
		{"after-channel-range", "var c chan int; for range c {}; unused()", "UNKNOWN", "UNKNOWN", "reachability_incomplete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, src := range map[string]string{
				"go.mod": "module example.org/check\n\ngo 1.26\n",
				"main.go": "package main\nimport (\"example.org/check/bridge\"; \"example.org/check/api\")\n" +
					"func unused(){ bridge.Step() }\nfunc invoke(f func()) { f() }\n" +
					"func opaqueCallback() func(){ panic(\"unobserved\") }\n" +
					"func opaquePointer() *api.Device { panic(\"unobserved\") }\n" +
					"func dispatch(m interface{ Second() }) { m.Second() }\nfunc flag() bool { return false }\n" +
					"func run() bool { bridge.Step(); return true }\nfunc fail() bool { panic(\"stop\") }\n" +
					"var _ = api.First\nfunc main(){ " + tc.entry + " }\n",
				"bridge/step.go": "package bridge\nimport \"example.org/check/api\"\nfunc Step(){\n api.First()\n var d api.Device\n d.Second()\n}\n",
				"api/api.go":     "package api\nfunc First() {}\ntype Device struct{ Enabled bool }\nfunc (*Device) Second() {}\n",
			} {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(src), 0644); err != nil {
					t.Fatal(err)
				}
			}
			ref := protocol.ProjectRef{Directory: root, Package: ".", Tags: []string{}}
			session := program.NewSession(ref)
			registry := SessionRegistry()
			for symbol, want := range map[string]string{"First": tc.first, "(*Device).Second": tc.second} {
				req := protocol.ConditionRequest{ProtocolVersion: protocol.Version, RequestID: "check", ProjectRef: ref,
					Condition: protocol.Condition{ID: "test", Kind: "operation", State: "reachable", Binding: protocol.Binding{
						ID: "op", ComponentID: "module", Module: "example.org/check", Package: "example.org/check/api", Symbol: symbol}}}
				got := registry.Check(context.Background(), session, req)
				if got.Status != want || got.Basis.Code != tc.code || len(got.Basis.Evidence) == 0 {
					t.Fatalf("%s %s: %+v", tc.name, symbol, got)
				}
				for index, ev := range got.Basis.Evidence {
					source, err := os.ReadFile(ev.File)
					if err != nil {
						t.Fatal(err)
					}
					if ev.SHA256 != fmt.Sprintf("%x", sha256.Sum256(source)) || ev.Line < 1 || ev.Column < 1 {
						t.Fatalf("invalid physical evidence: %+v", ev)
					}
					if want == "TRUE" && index > 0 {
						line := strings.Split(string(source), "\n")[ev.Line-1]
						if line[ev.Column-1] != '(' {
							t.Errorf("evidence is not anchored at invocation: %+v", ev)
						}
					}
				}
				switch want {
				case "TRUE":
					chain := got.Basis.Evidence
					wrapper := ".unused"
					if tc.name == "new-value" || tc.name == "new-guard" || tc.name == "range-evaluates-array-call" {
						wrapper = ".run"
					}
					if len(chain) != 4 || !strings.HasSuffix(chain[0].Function, ".main") ||
						!strings.HasSuffix(chain[2].Function, wrapper) || !strings.HasSuffix(chain[3].Function, ".Step") {
						t.Errorf("expected main -> unused -> bridge.Step -> target: %+v", chain)
					}
				case "FALSE":
					if !strings.Contains(got.Basis.Reason, "complete direct-call search") {
						t.Error(got.Basis.Reason)
					}
				}
			}
			if session.LoadCount() != 1 {
				t.Fatalf("both queries must share the same typed build, got %d loads", session.LoadCount())
			}
		})
	}
}
