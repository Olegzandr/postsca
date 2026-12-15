package handlers

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestNewValueCopiesNestedCellsAndSharesReferents(t *testing.T) {
	const module = "example.org/new-value-copy"
	const source = `package main
type Entry struct { Flag bool; Shared []bool; Target *bool }
type Panel struct { Items [1]Entry; SawTarget bool }
func (*Panel) Use() {}
func main() {
	var p Panel
	var target bool
	p.Items[0].Shared = []bool{false}
	p.Items[0].Target = &target
	q := new(p)
	q.Items[0].Flag = true
	q.Items[0].Shared[0] = true
	*q.Items[0].Target = true
	q.Items[0].Target = new(bool)
	p.SawTarget = *p.Items[0].Target
	p.Use()
	println(p.Items[0].Flag, p.Items[0].Shared[0], p.SawTarget)
}
`
	root := t.TempDir()
	for name, body := range map[string]string{"go.mod": "module " + module + "\n\ngo 1.26\n", "main.go": source} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	tool := os.Getenv("POSTSCA_GO")
	if tool == "" {
		tool = "go"
	}
	cmd := exec.Command(tool, "run", ".")
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("native run: %v\n%s", err, output)
	}
	t.Logf("native Go output: %q", output)
	native := strings.Fields(string(output))
	if strings.Join(native, " ") != "false true true" {
		t.Fatalf("unexpected native observations: %q", output)
	}
	member := func(parent *protocol.ValueSelector, name string) *protocol.ValueSelector {
		return &protocol.ValueSelector{Kind: "member", Name: name, Of: parent}
	}
	first := func(parent *protocol.ValueSelector) *protocol.ValueSelector {
		return &protocol.ValueSelector{Kind: "element", Key: 0, Of: parent}
	}
	receiver := &protocol.ValueSelector{Kind: "receiver"}
	entry := first(member(receiver, "Items"))
	session := program.NewSession(protocol.ProjectRef{Directory: root, Package: "."})
	for i, tc := range []struct {
		name string
		path *protocol.ValueSelector
	}{
		{"array-element-field", member(entry, "Flag")},
		{"shared-slice-element", first(member(entry, "Shared"))},
		{"pointer-rebinding", member(receiver, "SawTarget")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := protocol.ConditionRequest{RequestID: tc.name, Condition: protocol.Condition{
				Kind: "configuration", Binding: protocol.Binding{Module: module, Package: module, Symbol: "(*Panel).Use"},
				Property: &protocol.PropertyCheck{Subject: tc.path, Feature: "value.boolean", Operator: "eq", Literal: true},
			}}
			result := (ObjectConfiguration{}).Check(context.Background(), session, req)
			if result.Status != strings.ToUpper(native[i]) {
				t.Fatalf("native %s, analyzer %s: %s", native[i], result.Status, result.Basis.Reason)
			}
		})
	}
}
