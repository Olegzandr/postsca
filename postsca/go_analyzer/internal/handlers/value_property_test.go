package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestPropertyOfTypedLocalValues(t *testing.T) {
	for _, tc := range []struct {
		name, setup, target, probe, feature string
		operand                             any
		want                                string
	}{
		{"function-parameter-result", "n:=add(5); Target(n)", "Target", "", "value.integer", json.Number("6"), "TRUE"},
		{"false-at-site", "Target(add(2))", "Target", "", "value.integer", json.Number("6"), "FALSE"},
		{"lexical-unknown", "var call func() int; Target(call())", "Target", "", "value.integer", json.Number("6"), "UNKNOWN"},
		{"named-return", "Target(named(8))", "Target", "", "value.integer", json.Number("8"), "TRUE"},
		{"struct-copy", "p:=Info{N:1}; q:=p; q.N=2; Observe(p)", "Observe", "N", "value.integer", json.Number("1"), "TRUE"},
		{"intervening-pointer-method", "p:=Info{N:1}; p.Change(); Observe(p)", "Observe", "N", "value.integer", json.Number("1"), "UNKNOWN"},
		{"shared-map", "p:=map[string]int{\"x\":1}; q:=p; q[\"x\"]=3; Target(p[\"x\"])", "Target", "", "value.integer", json.Number("3"), "TRUE"},
		{"absent-known-key", "p:=map[string]int{\"x\":1}; Target(p[\"missing\"])", "Target", "", "value.integer", json.Number("0"), "TRUE"},
		{"value-method", "var m Meter; m.Note(6)", "(Meter).Note", "", "value.integer", json.Number("6"), "TRUE"},
		{"pointer-method", "var m Meter; m.Write(3)", "(*Meter).Write", "", "value.integer", json.Number("6"), "FALSE"},
		{"ambiguous", "Target(1); Target(2)", "Target", "", "value.integer", json.Number("2"), "UNKNOWN"},
		{"byte-length-utf8", "s:=\"ё\"; Target(len([]byte(s)))", "Target", "", "value.integer", json.Number("2"), "TRUE"},
		{"byte-copy", "buf:=[]byte(\"ab\"); s:=string(buf); buf[0]=90; Target(intText(s))", "Target", "", "value.integer", json.Number("1"), "TRUE"},
		{"byte-slice-alias", "a:=[]byte(\"ab\"); b:=a; b[0]=90; Target(intText(string(a)))", "Target", "", "value.integer", json.Number("1"), "FALSE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "package main\ntype Info struct{N int}\nfunc(p *Info)Change(){p.N=2}\ntype Meter struct{}\nfunc(Meter)Note(int){}\nfunc(*Meter)Write(int){}\nfunc add(v int) int{return v+1}\nfunc named(v int)(out int){out=v;return}\nfunc Target(v int){}\nfunc Observe(p Info){}\nfunc main(){" + tc.setup + "}\n"
			source += "func intText(s string) int {if s==\"ab\" {return 1};return 0}\n"
			for filename, body := range map[string]string{"go.mod": "module example.org/prop\n\ngo 1.26\n", "main.go": source} {
				if err := os.WriteFile(filepath.Join(root, filename), []byte(body), 0644); err != nil {
					t.Fatal(err)
				}
			}
			subject := &protocol.ValueSelector{Kind: "argument", Index: 0}
			if tc.probe != "" {
				subject = &protocol.ValueSelector{Kind: "member", Of: subject, Name: tc.probe}
			}
			session := program.NewSession(protocol.ProjectRef{Directory: root, Package: ".", Tags: []string{}})
			req := protocol.ConditionRequest{RequestID: "property", Condition: protocol.Condition{Kind: "data_property", Binding: protocol.Binding{Module: "example.org/prop", Package: "example.org/prop", Symbol: tc.target}, Property: &protocol.PropertyCheck{Subject: subject, Feature: tc.feature, Operator: "eq", Literal: tc.operand, Interpretation: "actual"}}}
			got := (ValueProperty{}).Check(context.Background(), session, req)
			if got.Status != tc.want || got.Basis.Reason == "" {
				t.Fatalf("%+v", got)
			}
			if tc.want != "UNKNOWN" {
				if len(got.Basis.Evidence) < 2 {
					t.Fatalf("missing source evidence: %+v", got.Basis)
				}
				first := got.Basis.Evidence[0]
				line := strings.Split(source, "\n")[first.Line-1]
				if line[first.Column-1] != '(' {
					t.Fatalf("expected physical invocation, got %+v", first)
				}
			}
			for _, ev := range got.Basis.Evidence {
				if ev.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(source))) {
					t.Fatal("evidence does not identify parsed bytes", ev)
				}
			}
		})
	}
}
