package main

import (
	"context"
	"encoding/json"
	"testing"

	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestConstantArgumentRequiresEvidenceAtActualPosition(t *testing.T) {
	directory := operationProject(t, `package main
func Observe(left, right string, tail ...string) {}
func main() {
	const label = "fi" + "rst"
	var dynamic = "second"
	Observe(label, dynamic, "tail")
}
`)
	request := operationRequestFor(directory, "Observe")
	request.Condition.Kind = "data_property"
	request.Condition.State = ""
	session := program.NewSession(request.ProjectRef)
	registry := handlers.DefaultRegistry()
	for _, tc := range []struct {
		index           string
		literal, status string
	}{
		{"0.0", "first", "TRUE"}, {"1e0", "second", "UNKNOWN"},
		{"0", "second", "UNKNOWN"}, {"2", "tail", "UNKNOWN"},
		{"1e100", "absent", "UNKNOWN"},
	} {
		request.Condition.StringArgument = &protocol.StringArgument{Index: argumentIndex(json.Number(tc.index)), Literal: tc.literal}
		result := registry.Check(context.Background(), session, request)
		if result.Status != tc.status {
			t.Fatalf("argument %s = %q: %+v", tc.index, tc.literal, result)
		}
		if tc.status == "TRUE" && (len(result.Basis.Evidence) != 1 || result.Basis.Evidence[0].Line != 6 || len(result.Basis.Evidence[0].SHA256) != 64) {
			t.Fatalf("missing call-site evidence: %+v", result.Basis)
		}
		if tc.status == "UNKNOWN" && result.Basis.Code != "argument_value_unknown" {
			t.Fatalf("missing uncertainty reason: %+v", result.Basis)
		}
	}
	if session.LoadCount() != 1 {
		t.Fatalf("project loads: %d", session.LoadCount())
	}
}
