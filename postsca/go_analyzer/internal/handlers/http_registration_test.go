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

func TestTerminalLocalRegistration(t *testing.T) {
	const preamble = `package main
import "net/http"
type Router = http.ServeMux
func Count() {}
func paint(http.ResponseWriter, *http.Request) { Count() }
func factory() func(http.ResponseWriter, *http.Request) { Count(); return paint }
var published *Router
`
	for _, tc := range []struct{ name, body, want string }{
		{"typed-alias", `var board Router; board.HandleFunc("/", paint)`, "FALSE"},
		{"closure", `var board Router; board.Handle("/", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { Count() }))`, "FALSE"},
		{"published", `var board Router; published = &board; board.HandleFunc("/", paint)`, "UNKNOWN"},
		{"global", `http.HandleFunc("/", paint)`, "UNKNOWN"},
		{"registration-before-direct-call", `var board Router; board.HandleFunc("/", paint); Count()`, "UNKNOWN"},
		{"factory-evaluated-before-registration", `var board Router; board.HandleFunc("/", factory())`, "TRUE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range map[string]string{"go.mod": "module example.org/callback\n\ngo 1.26\n",
				"main.go": preamble + "func main() { " + tc.body + " }\n"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ref := protocol.ProjectRef{Directory: dir, Package: "."}
			req := protocol.ConditionRequest{RequestID: "http-registration", ProjectRef: ref,
				Condition: protocol.Condition{Kind: "operation", State: "reachable", Binding: protocol.Binding{
					Module: "example.org/callback", Package: "example.org/callback", Symbol: "Count"}}}
			got := (OperationReachable{}).Check(context.Background(), program.NewSession(ref), req)
			if got.Status != tc.want || got.Basis.Reason == "" {
				t.Fatalf("want %s, got %+v", tc.want, got)
			}
			if tc.want == "FALSE" {
				last := got.Basis.Evidence[len(got.Basis.Evidence)-1]
				if got.Basis.Code != "unreachable_from_main" || !strings.Contains(last.Detail, "fresh local ServeMux") {
					t.Fatalf("missing registration evidence: %+v", got.Basis)
				}
			}
		})
	}
}
