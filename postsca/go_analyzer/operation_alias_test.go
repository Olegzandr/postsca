package main

import (
	"context"
	"testing"

	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/program"
)

func TestOperationAliasUsesTypedReceiverIdentity(t *testing.T) {
	directory := operationProject(t, `package main
type A struct{}
type Alias = A
type Again = Alias
type Ptr = *Alias
type B A
func (Alias) Close() {}
func (B) Close() {}
func (*Alias) Refresh() {}
func main() {
    var a Again
    a.Close()
    a.Refresh()
}
`)
	request := operationRequestFor(directory, "(A).Close")
	session := program.NewSession(request.ProjectRef)
	registry := handlers.DefaultRegistry()
	for _, tc := range []struct {
		symbols []string
		line    int
	}{
		{[]string{"(A).Close", "(Alias).Close", "(Again).Close"}, 12},
		{[]string{"(*A).Refresh", "(*Alias).Refresh", "(Ptr).Refresh"}, 13},
		{[]string{"(B).Close", "(*A).Close", "(Alias).Refresh", "(*Ptr).Refresh"}, 0},
	} {
		var file, digest string
		var column int
		for i, symbol := range tc.symbols {
			request.Condition.Binding.Symbol = symbol
			result := registry.Check(context.Background(), session, request)
			if tc.line == 0 {
				if result.Status != "FALSE" || result.Basis.Code != "typed_call_absent" {
					t.Errorf("%s matched another receiver: %+v", symbol, result)
				}
				continue
			}
			if result.Status != "TRUE" || len(result.Basis.Evidence) != 1 {
				t.Errorf("%s should identify one call: %+v", symbol, result)
				continue
			}
			location := result.Basis.Evidence[0]
			if i == 0 {
				file, digest, column = location.File, location.SHA256, location.Column
			}
			if len(digest) != 64 || location.File != file || location.Line != tc.line || location.Column != column || location.SHA256 != digest {
				t.Errorf("%s: inconsistent source location: %+v", symbol, location)
			}
		}
	}
}

func TestOperationAliasOfInstantiatedReceiver(t *testing.T) {
	for _, tc := range []struct {
		name, use, integerStatus, stringStatus string
	}{
		{"concrete", "func main() { Box[string]{}.Close() }", "FALSE", "TRUE"},
		{"open", "func use[T any](b Box[T]) { b.Close() }; func main() {}", "UNKNOWN", "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := operationProject(t, `package main
type Box[T any] struct{}
func (Box[T]) Close() {}
type IntBox = Box[int]
type StringBox = Box[string]
`+tc.use+"\n")
			request := operationRequestFor(directory, "(Box).Close")
			session := program.NewSession(request.ProjectRef)
			registry := handlers.DefaultRegistry()
			for symbol, status := range map[string]string{
				"(Box).Close": "TRUE", "(IntBox).Close": tc.integerStatus, "(StringBox).Close": tc.stringStatus,
			} {
				request.Condition.Binding.Symbol = symbol
				result := registry.Check(context.Background(), session, request)
				if result.Status != status {
					t.Errorf("%s: want %s; got %+v", symbol, status, result)
				}
			}
		})
	}
}
