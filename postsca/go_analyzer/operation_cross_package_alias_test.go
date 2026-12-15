package main

import (
	"context"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/program"
)

func TestOperationCrossPackageAliasPointerReceiver(t *testing.T) {
	const module = "example.org/operation-control"
	project := operationProject(t, `package main
import "example.org/operation-control/api"
func main() { var h api.Handle; h.Close(); var b api.Buffer; b.WriteString("ok") }
`)
	writeFile(t, filepath.Join(project, "impl", "handle.go"), `package impl
type Handle struct{}
func (h *Handle) Close() { h.flush() }
func (*Handle) flush() {}
`)
	writeFile(t, filepath.Join(project, "api", "handle.go"), `package api
import "example.org/operation-control/impl"
import "bytes"
type Handle = impl.Handle
type Pointer = *impl.Handle
type Buffer = bytes.Buffer
type Other impl.Handle
func (*Other) Close() {}
`)
	req := operationRequestFor(project, "(*Handle).Close")
	req.ProjectRef.Package = "./..."
	registry := handlers.DefaultRegistry()
	session := program.NewSession(req.ProjectRef)
	for _, tc := range []struct{ pkg, symbol, status string }{
		{"api", "(*Handle).Close", "TRUE"},
		{"impl", "(*Handle).Close", "TRUE"},
		{"api", "(Pointer).Close", "TRUE"},
		{"api", "(Handle).Close", "FALSE"},
		{"api", "(*Other).Close", "FALSE"},
		{"impl", "(*Handle).flush", "TRUE"},
		{"api", "(*Handle).flush", "FALSE"},
	} {
		req.Condition.Binding.Package = module + "/" + tc.pkg
		req.Condition.Binding.Symbol = tc.symbol
		got := registry.Check(context.Background(), session, req)
		if got.Status != tc.status {
			t.Errorf("%s %s: want %s, got %s / %s", tc.pkg, tc.symbol, tc.status, got.Status, got.Basis.Code)
		}
	}
	req.Condition.Binding.Package = module + "/api"
	req.Condition.Binding.Symbol = "(*Buffer).WriteString"
	result := registry.Check(context.Background(), session, req)
	if result.Status != "UNKNOWN" || result.Basis.Code != "unsupported" {
		t.Fatalf("alias to bytes.Buffer: want UNKNOWN / unsupported, got %s / %s", result.Status, result.Basis.Code)
	}
}
