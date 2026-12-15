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

func TestConfigurationObjectAtUse(t *testing.T) {
	const definitions = `package main
type Policy struct { Enabled, Backup bool; Flags map[string]string }
func New()*Policy{return &Policy{Backup:true, Flags:map[string]string{"x":"initial"}}}
func(p *Policy) Force(v bool){p.Enabled=v}
func(p *Policy) Use(){}
type Side struct{}
func(Side) Nop(){}
func change(p *Policy) Side {p.Force(true);return Side{}}
func changeField(v *bool){*v=true}
func flip(p *Policy) int {p.Force(true);return 1}
`
	const mod = "example.org/cfg-check"
	for _, tc := range []struct{ name, main, field, want string }{
		{"zero", "var p Policy; p.Use()", "Enabled", "FALSE"},
		{"value-receiver-side-effect", "p:=New(); change(p).Nop(); p.Use()", "Enabled", "TRUE"},
		{"unary-side-effect", "p:=New(); _ = -flip(p); p.Use()", "Enabled", "TRUE"},
		{"scalar-copy", "p:=New(); q:=*p; q.Force(true); p.Use()", "Enabled", "FALSE"},
		{"shared-map-in-copy", `p:=New(); q:=*p; q.Flags["x"]="changed"; p.Use()`, "Flags", "TRUE"},
		{"escaped-field", "p:=New(); f:=changeField; f(&p.Enabled); p.Use()", "Enabled", "UNKNOWN"},
		{"independent-field", "p:=New(); f:=changeField; f(&p.Enabled); p.Use()", "Backup", "TRUE"},
		{"branch-without-use", "p:=New(); if flag() { p.Force(true) } else { p.Use() }", "Enabled", "FALSE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := definitions + "func main(){" + tc.main + "}\n"
			// The unresolved predicate only controls which arm is taken.
			if tc.name == "branch-without-use" {
				source = strings.Replace(source, "package main", "package main\nimport \"os\"", 1) + "func flag() bool{return os.Getenv(\"TEST_FLAG\")!=\"\"}\n"
			}
			for name, body := range map[string]string{"go.mod": "module " + mod + "\n\ngo 1.26\n", "main.go": source} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0644); err != nil {
					t.Fatal(err)
				}
			}
			probe := &protocol.ValueSelector{Kind: "member", Name: tc.field, Of: &protocol.ValueSelector{Kind: "receiver"}}
			prop := &protocol.PropertyCheck{Feature: "value.boolean", Operator: "eq", Literal: true, Subject: probe}
			if tc.field == "Flags" {
				prop.Subject = &protocol.ValueSelector{Kind: "element", Of: probe, Key: "x"}
				prop.Feature = "value.string"
				prop.Literal = "changed"
			}
			req := protocol.ConditionRequest{RequestID: "configuration", Condition: protocol.Condition{
				Kind: "configuration", Binding: protocol.Binding{Module: mod, Package: mod, Symbol: "(*Policy).Use"}, Property: prop}}
			session := program.NewSession(protocol.ProjectRef{Directory: root, Package: ".", Tags: []string{}})
			got := (ObjectConfiguration{}).Check(context.Background(), session, req)
			if got.Status != tc.want || got.Basis.Reason == "" || len(got.Basis.Evidence) == 0 {
				t.Fatalf("%+v", got)
			}
			lines := strings.Split(source, "\n")
			for i, ev := range got.Basis.Evidence {
				if ev.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(source))) {
					t.Fatal("evidence hash differs from parsed source", ev)
				}
				if i == 0 && tc.want != "UNKNOWN" && !strings.HasSuffix(lines[ev.Line-1][:ev.Column], ".Use(") {
					t.Fatal("evidence does not locate the use", ev)
				}
				if tc.name == "branch-without-use" && strings.Contains(ev.Detail, "Force") {
					t.Fatal("evidence for an arm that did not reach use", ev)
				}
			}
		})
	}
}
