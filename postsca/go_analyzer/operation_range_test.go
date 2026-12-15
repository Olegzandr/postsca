package main

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperationRangeInvocations(t *testing.T) {
	const declarations = "package main\ntype A struct{}\nfunc (A) Each(yield func(int) bool) {}\n"
	cases := []struct {
		name, source, symbol, status, anchor string
	}{
		{"direct method", "func main(){ for range (A{}).Each {} }", "(A).Each", "TRUE", "range"},
		{"read only", "func main(){ f := (A{}).Each; _ = f }", "(A).Each", "FALSE", ""},
		{"slice of method values", "func main(){ for range []func(func(int) bool){(A{}).Each} {} }", "(A).Each", "FALSE", ""},
		{"indirect iterator", "func main(){ f := (A{}).Each; for range f {} }", "(A).Each", "UNKNOWN", "range"},
		{"generic iterator", "func visit[F ~func(func(int) bool)](f F){ for range f {} }\nfunc main(){ visit((A{}).Each) }", "(A).Each", "UNKNOWN", "range"},
		{"generic slice", "func visit[S ~[]func(func(int) bool)](s S){ for range s {} }\nfunc main(){ visit([]func(func(int) bool){(A{}).Each}) }", "(A).Each", "FALSE", ""},
		{"interface method", "func visit(x interface{ Each(func(int)bool) }){ for range x.Each {} }\nfunc main(){}", "(A).Each", "UNKNOWN", "range"},
		{"factory returns iterator", "func source() func(func(int)bool){ return (A{}).Each }; func main(){ for range source() {} }", "(A).Each", "UNKNOWN", "range"},
		{"factory itself", "func source() func(func(int)bool){ return (A{}).Each }\nfunc main(){ for range source() {} }", "source", "TRUE", "() {} }"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			source := declarations + tc.source + "\n"
			dir := operationProject(t, source)
			result := checkTypedOperation(operationRequestFor(dir, tc.symbol))
			code := map[string]string{"TRUE": "typed_call_present", "FALSE": "typed_call_absent", "UNKNOWN": "dynamic_call_target"}[tc.status]
			if result.Status != tc.status || result.Basis.Code != code || len(result.Basis.Evidence) != 1 {
				t.Fatalf("unexpected observation: %+v", result)
			}
			if tc.anchor != "" {
				at := strings.Index(source, tc.anchor)
				prefix := source[:at]
				line, column := strings.Count(prefix, "\n")+1, at-strings.LastIndex(prefix, "\n")
				got := result.Basis.Evidence[0]
				if got.File != filepath.Join(dir, "main.go") || got.Line != line || got.Column != column ||
					got.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(source))) {
					t.Fatalf("evidence must identify the physical invocation at %d:%d: %+v", line, column, got)
				}
				if tc.status == "UNKNOWN" && !strings.Contains(got.Detail, "range") && !strings.Contains(got.Detail, "Interface dispatch") {
					t.Fatalf("missing reason for unresolved iterator: %s", got.Detail)
				}
			}
		})
	}
}
